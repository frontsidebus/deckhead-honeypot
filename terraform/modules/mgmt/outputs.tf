output "instance_id" {
  description = "Instance id of the mgmt node (target for SSM Run Command)."
  value       = aws_instance.mgmt.id
}

output "public_ip" {
  description = "Elastic IP of the mgmt node."
  value       = aws_eip.mgmt.public_ip
}

output "dns_records" {
  description = "DNS records to create by hand or in another stack, as a list of {name, type, value}."
  value = [
    for host in distinct([var.console_host, var.grafana_host]) :
    { name = host, type = "A", value = aws_eip.mgmt.public_ip }
  ]
}

output "instance_role_arn" {
  description = "ARN of the mgmt node's instance role."
  value       = aws_iam_role.instance.arn
}

output "instance_role_name" {
  description = "Name of the mgmt node's instance role."
  value       = aws_iam_role.instance.name
}

output "security_group_id" {
  description = "Security group of the mgmt node."
  value       = aws_security_group.mgmt.id
}

output "vpc_id" {
  description = "The dedicated mgmt VPC."
  value       = aws_vpc.mgmt.id
}

output "data_volume_id" {
  description = "EBS volume mounted at /var/lib/deckhead."
  value       = aws_ebs_volume.data.id
}

output "env_parameter_name" {
  description = "SSM parameter holding the current mgmt.env contents."
  value       = aws_ssm_parameter.env.name
}
