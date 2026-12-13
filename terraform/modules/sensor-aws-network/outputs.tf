output "region" {
  description = "Region of this network."
  value       = var.region
}

output "vpc_id" {
  description = "Id of the sensor VPC."
  value       = aws_vpc.sensors.id
}

output "subnet_id" {
  description = "Id of the public subnet. Known only once the subnet has its route to the internet gateway, so that a sensor created from it can reach the internet from its first boot."
  value       = aws_subnet.public.id

  depends_on = [aws_route_table_association.public]
}

output "availability_zone" {
  description = "Zone the subnet was created in."
  value       = aws_subnet.public.availability_zone
}

output "vpc_cidr" {
  description = "IPv4 range of the VPC."
  value       = aws_vpc.sensors.cidr_block
}
