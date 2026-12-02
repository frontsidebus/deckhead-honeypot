"""How the two expensive views avoid doing the same work twice: a range that ends now is put on a
grid, concurrent requests for one answer share one build, a scored source is scored once, and a view
that refreshes is given the answer of the grid point before while the next one is built."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from conftest import NOW, run
from deckhead_console import config
from deckhead_console.main import create_app
from deckhead_console.service import TtlCache
from deckhead_console.validation import ApiError
from starlette.testclient import TestClient
from synth import AGENT_IP, HUMAN_IP, SCANNER_IP, agent_scenario, decoy, human_scenario, scanner_scenario

T0 = NOW - 3_000
N = int(NOW)


@pytest.fixture
def loaded(fake, placements, tok):
    for scenario in (agent_scenario(T0, tok, placements), scanner_scenario(T0 - 600), human_scenario(T0 - 900)):
        for index, docs in scenario.items():
            fake.add(index, *docs)
    return fake


@pytest.fixture
def svc(fake, settings):
    return create_app(settings, transport=fake.transport(), clock=lambda: NOW).state.service


def fetches(fake) -> int:
    """Per-source event fetches: the expensive requests of the ranking."""
    return sum(1 for _i, b in fake.searches() if b["max_hits"] == config.SOURCE_EVENTS_PER_INDEX)


# ------------------------------------------------------------------ the grid
@pytest.mark.parametrize("span, step", [(900, 10), (3_600, 10), (6 * 3_600, 15), (86_400, 60), (7 * 86_400, 60), (30 * 86_400, 60)])
def test_a_range_that_ends_now_is_moved_onto_a_grid(svc, span, step):
    for end in (N + 1, N + 7, N - 20, N + step - 1):
        start, stop, grid = svc._grid(end - span, end)
        assert stop % step == 0 and 0 <= stop - end < step and stop - start == span  # forward, by less than one step, same length
        assert grid == step
    assert len({svc._grid(e - span, e)[:2] for e in range(N + 1, N + 1 + step)}) <= 2  # a step's worth of requests: at most two ranges


def test_the_grid_moves_a_range_by_a_sliver_of_its_length(svc):
    for span in (900, 3_600, 86_400, config.MAX_RANGE_S):
        for end in range(N - 30, N + 30, 7):
            start, _stop, _ttl = svc._grid(end - span, end)
            assert 0 <= start - (end - span) <= max(config.RANGE_GRID_MIN_S, span / config.RANGE_GRID_PARTS) <= span * 0.012
    assert config.RANGE_GRID_MAX_S <= 2 * config.CACHE_TTL_S  # no range is reused much longer than the others


@pytest.mark.parametrize("span", [1, 5, 60, 899])
def test_a_short_range_is_used_as_given(svc, span):
    """Ten seconds are no sliver of a one-minute range."""
    assert svc._grid(N + 1 - span, N + 1) == (N + 1 - span, N + 1, 0)


def test_a_range_that_ended_earlier_is_used_as_given(svc, client, loaded):
    assert svc._grid(N - 7_207, N - 3_607) == (N - 7_207, N - 3_607, 0)
    d = client.get(f"/api/v1/sources?from={N - 3_707}&to={N - 3_307}").json()
    assert (d["from"], d["to"]) == (N - 3_707, N - 3_307) and [r["src_ip"] for r in d["sources"]] == [SCANNER_IP]


def test_requests_a_few_seconds_apart_share_one_answer(client, loaded):
    a = client.get(f"/api/v1/sources?from={N + 1 - 86_400}&to={N + 1}&limit=50").json()
    n = len(loaded.requests)
    b = client.get(f"/api/v1/sources?from={N + 9 - 86_400}&to={N + 9}&limit=50").json()
    c = client.get("/api/v1/sources?limit=50").json()  # the default range is the same one
    assert a == b == c and len(loaded.requests) == n
    # the answer says what it covers: the day up to the grid point, of which nothing after "now" exists yet
    assert (a["from"], a["to"]) == (N + 60 - 86_400, N + 1)
    assert [r["src_ip"] for r in a["sources"]] == [AGENT_IP, SCANNER_IP, HUMAN_IP]
    m = client.get(f"/api/v1/map?from={N + 3 - 86_400}&to={N + 3}").json()
    n = len(loaded.requests)
    assert client.get(f"/api/v1/map?from={N + 30 - 86_400}&to={N + 30}").json() == m and len(loaded.requests) == n


def test_the_grid_changes_no_result(fake, loaded, settings):
    """Nothing is indexed after "now", so moving the end forward adds nothing: the live answer is the
    answer for exactly the grid's range, asked for when that range has just ended."""
    def ask(clock: float, query: str) -> dict:
        with TestClient(create_app(settings, transport=fake.transport(), clock=lambda: clock)) as c:
            return c.get("/api/v1/sources?limit=50" + query).json()

    live = ask(NOW, "")
    exact = ask(NOW + 59, f"&from={N + 60 - 86_400}&to={N + 60}")
    assert (exact["from"], exact["to"]) == (N + 60 - 86_400, N + 60) and len(live["sources"]) == 3
    assert {**exact, "to": live["to"]} == live


# ------------------------------------------------------------------ a view that refreshes does not wait
class Stepped:
    """A clock the test moves, and a Quickwit that answers only when the test lets it."""

    def __init__(self, fake, settings, geo=None):
        self.now, self.gate, self.fake = NOW, asyncio.Event(), fake
        self.gate.set()
        inner = fake.transport()

        async def handle(request):
            await self.gate.wait()
            return await inner.handle_async_request(request)

        self.svc = create_app(settings, transport=httpx.MockTransport(handle), clock=lambda: self.now, geo=geo).state.service

    async def settle(self):
        for _ in range(200):
            await asyncio.sleep(0)
            if not self.svc._cache._building and not self.svc._scores._building:
                return
        raise AssertionError("builds did not finish")


@pytest.mark.parametrize("view", ["sources", "map"])
def test_a_refresh_is_answered_at_once_and_the_next_one_has_the_news(fake, loaded, settings, view):
    async def go():
        s = Stepped(fake, settings)
        ask = (lambda: s.svc.sources(None, None, 50)) if view == "sources" else (lambda: s.svc.map(None, None, None))
        first = await ask()
        s.now += 61  # the view's next refresh: the grid has moved on
        fake.add("deckhead-decoy", *(decoy(NOW + 30 + i, "192.0.2.77") for i in range(5)))
        s.gate.clear()  # Quickwit is slow from here on
        second = await asyncio.wait_for(ask(), 1)  # ... and the refresh does not wait for it
        assert second is first and second["to"] == N + 1
        s.gate.set()
        await s.settle()
        s.now += 5
        n = len(fake.requests)
        third = await ask()
        assert len(fake.requests) == n and third["to"] == N + 62 and third["from"] == first["from"] + 60
        return first, third

    first, third = run(go())
    count = (lambda d: len(d["sources"])) if view == "sources" else (lambda d: d["totals"]["sources"])
    assert count(third) == count(first) + 1


@pytest.mark.parametrize("span, later, waits", [(86_400, 120, False), (86_400, 185, True), (3_600, 115, False), (3_600, 135, True),
                                                (1_800, 60, False), (1_800, 75, True), (900, 30, False), (900, 45, True)])  # fmt: skip
def test_an_answer_too_far_behind_is_not_served(fake, loaded, settings, span, later, waits):
    """At most two minutes, and at most a thirtieth of the range."""
    async def go():
        s = Stepped(fake, settings)
        first = await s.svc.sources(N - span, N, 50)
        s.now += later
        n = len(fake.requests)
        again = await s.svc.sources(int(s.now) - span, int(s.now), 50)
        await s.settle()
        return first, again, len(fake.requests) > n

    first, again, asked = run(go())
    assert asked and (again is first) is not waits
    assert again["to"] == (N + later + 1 if waits else N)


def test_a_range_that_ended_earlier_is_never_answered_from_another_range(fake, loaded, settings):
    async def go():
        s = Stepped(fake, settings)
        a = await s.svc.sources(N - 9_000, N - 3_600, 50)
        b = await s.svc.sources(N - 9_000 + 60, N - 3_600 + 60, 50)
        return a, b

    a, b = run(go())
    assert a is not b and (b["from"], b["to"]) == (N - 9_000 + 60, N - 3_600 + 60)


def test_a_failed_background_build_is_reported_by_the_request_that_needs_it(fake, loaded, settings):
    async def go():
        s = Stepped(fake, settings)
        first = await s.svc.sources(None, None, 50)
        fake.raise_timeout = True
        s.now += 61
        served = await s.svc.sources(None, None, 50)
        await s.settle()
        s.now += 200  # nothing recent enough is left to serve
        return first, served, await s.svc.sources(None, None, 50)

    first, served, later = run(go())
    assert served is first and later["sources"] == [] and set(later["errors"]) == set(config.INDEXES)


# ------------------------------------------------------------------ sharing work
def test_the_25_and_the_50_source_rankings_score_each_source_once(client, loaded):
    for i in range(40):
        loaded.add("deckhead-decoy", *(decoy(T0 + i + k, f"192.0.2.{60 + i}") for k in range(40 - i)))
    small = client.get("/api/v1/sources?limit=25").json()["sources"]
    first = fetches(loaded)
    assert first == 3 * len(small) == 3 * 25  # one fetch per source and index
    big = client.get("/api/v1/sources?limit=50").json()["sources"]
    assert len(big) == 43 and fetches(loaded) - first == 3 * (len(big) - len(small))  # only the sources not scored yet
    by_ip = {r["src_ip"]: r for r in big}
    assert all(by_ip[r["src_ip"]] == r for r in small)  # and a source reads the same in both


def test_concurrent_requests_for_one_answer_build_it_once(svc, loaded):
    async def go():
        return await asyncio.gather(*(svc.sources(None, None, 50) for _ in range(4)), svc.map(None, None, None))

    *rankings, _map = run(go())
    assert all(r is rankings[0] for r in rankings)
    assert fetches(loaded) == 9 and sum(1 for _i, b in loaded.searches() if "ips" in b.get("aggs", {}) and b["query"] == "*" and
                                        b["aggs"]["ips"]["terms"]["size"] == config.MAX_SOURCES * 2) == 3  # fmt: skip


def test_an_error_is_not_remembered_and_reaches_every_waiter():
    cache, calls = TtlCache(4), []

    async def build():
        calls.append(1)
        await asyncio.sleep(0)
        if len(calls) == 1:
            raise ApiError(502, "quickwit_error", "down")
        return "ok"

    async def go():
        first = await asyncio.gather(*(cache.get(("k",), build, 30) for _ in range(3)), return_exceptions=True)
        return first, await cache.get(("k",), build, 30), await cache.get(("k",), build, 30)

    first, second, third = run(go())
    assert all(isinstance(e, ApiError) for e in first) and (second, third) == ("ok", "ok") and len(calls) == 2


def test_a_waiter_that_gives_up_does_not_cancel_the_build_for_the_others():
    cache, done = TtlCache(4), []

    async def build():
        await asyncio.sleep(0.01)
        done.append(1)
        return "ok"

    async def go():
        impatient = asyncio.ensure_future(cache.get(("k",), build, 30))
        patient = asyncio.ensure_future(cache.get(("k",), build, 30))
        await asyncio.sleep(0)
        impatient.cancel()
        return await patient

    assert run(go()) == "ok" and done == [1]


def test_the_cache_is_bounded_and_expires():
    cache = TtlCache(3)

    async def go():
        for i in range(5):
            await cache.get((i,), lambda i=i: asyncio.sleep(0, i), 30)
        calls = []

        async def again():
            calls.append(1)
            return "new"

        return len(cache._done), await cache.get((4,), again, 30), await cache.get((4,), again, 0), calls

    size, kept, expired, calls = run(go())
    assert size == 3 and kept == 4 and expired == "new" and calls == [1]
    assert config.SCORE_CACHE_ENTRIES >= 2 * config.MAX_SOURCES
