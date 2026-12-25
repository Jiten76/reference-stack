# The machines of docs/cloud-test-plan.md. Nothing here runs without `terraform apply`,
# which costs money and is asked for separately.
terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "region" { default = "us-west-2" }
variable "my_address" {
  description = "The one address that may use SSH, as a.b.c.d/32"
  type        = string
  validation {
    condition     = can(regex("^[0-9.]+/32$", var.my_address))
    error_message = "Give exactly one address, ending in /32."
  }
}
variable "ssh_public_key" {
  description = "The public half of a key made for this test only"
  type        = string
}
variable "alert_email" { type = string }
variable "hours" {
  description = "Every machine deletes itself after this long"
  default     = 10
  validation {
    condition     = var.hours >= 1 && var.hours <= 10
    error_message = "1 to 10 hours."
  }
}

locals {
  tag = "prodfleet-test"
  machines = {
    host-1    = { type = "c7g.2xlarge", zone = 0, address = "10.60.0.10" }
    host-2    = { type = "c7g.2xlarge", zone = 1, address = "10.60.1.10" }
    host-3    = { type = "c7g.2xlarge", zone = 2, address = "10.60.2.10" }
    gateway-1 = { type = "c7g.xlarge", zone = 0, address = "10.60.0.20" }
    gateway-2 = { type = "c7g.xlarge", zone = 1, address = "10.60.1.20" }
    support   = { type = "c7g.xlarge", zone = 2, address = "10.60.2.30" }
    load      = { type = "c7g.2xlarge", zone = 2, address = "10.60.2.40" }
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = { Purpose = local.tag } }
}

data "aws_availability_zones" "up" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}
data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id"
}

resource "aws_vpc" "lab" { cidr_block = "10.60.0.0/16" }
resource "aws_internet_gateway" "lab" { vpc_id = aws_vpc.lab.id }
resource "aws_subnet" "zone" {
  count             = 3
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.60.${count.index}.0/24"
  availability_zone = data.aws_availability_zones.up.names[count.index]
}
resource "aws_route_table" "out" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}
resource "aws_route_table_association" "zone" {
  count          = 3
  subnet_id      = aws_subnet.zone[count.index].id
  route_table_id = aws_route_table.out.id
}

resource "aws_security_group" "lab" {
  name   = local.tag
  vpc_id = aws_vpc.lab.id
  ingress {
    description = "SSH from the owner only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.my_address]
  }
  ingress {
    description = "Between these machines"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    self        = true
  }
  ingress {
    description = "The hosts store their sealed ledgers"
    from_port   = 9000
    to_port     = 9000
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.lab.cidr_block]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# etcd has no password, and whoever can write to it chooses the primary: only the three
# hosts reach it, the databases and Patroni.
resource "aws_security_group" "hosts" {
  name   = "${local.tag}-hosts"
  vpc_id = aws_vpc.lab.id
  ingress {
    description = "SSH from the owner only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.my_address]
  }
  ingress {
    description = "Between the hosts"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    self        = true
  }
  dynamic "ingress" {
    for_each = { "Yukti" = 8000, "SSH from load" = 22 }
    content {
      description     = ingress.key
      from_port       = ingress.value
      to_port         = ingress.value
      protocol        = "tcp"
      security_groups = [aws_security_group.lab.id]
    }
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_key_pair" "lab" {
  key_name   = local.tag
  public_key = var.ssh_public_key
}

resource "aws_instance" "m" {
  for_each                    = local.machines
  ami                         = data.aws_ssm_parameter.ubuntu.value
  instance_type               = each.value.type
  subnet_id                   = aws_subnet.zone[each.value.zone].id
  private_ip                  = each.value.address
  vpc_security_group_ids      = [startswith(each.key, "host-") ? aws_security_group.hosts.id : aws_security_group.lab.id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true
  # powering off, which each machine does by itself after var.hours, deletes it
  instance_initiated_shutdown_behavior = "terminate"
  user_data_replace_on_change          = true
  user_data = templatefile("${path.module}/first-boot.sh", {
    name    = each.key
    minutes = var.hours * 60
    hosts   = join("\n", [for n, m in local.machines : "${m.address} ${n}"])
  })
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  root_block_device {
    volume_type           = "gp3"
    volume_size           = 50
    encrypted             = true
    delete_on_termination = true
  }
  dynamic "ebs_block_device" { # the database's own disk, so that a test can fill it
    for_each = startswith(each.key, "host-") ? [1] : []
    content {
      device_name           = "/dev/sdf"
      volume_type           = "gp3"
      volume_size           = 50
      encrypted             = true
      delete_on_termination = true
    }
  }
  tags        = { Name = "${local.tag}-${each.key}" }
  volume_tags = { Name = "${local.tag}-${each.key}", Purpose = local.tag }
  # first boot needs the way out
  depends_on = [aws_budgets_budget.alert, aws_route_table_association.zone]
}

# A second line only: AWS updates billing data about once a day.
resource "aws_budgets_budget" "alert" {
  name         = local.tag
  budget_type  = "COST"
  limit_amount = "100"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  dynamic "notification" {
    for_each = [50, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "ABSOLUTE_VALUE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}

output "machines" { value = { for n, m in local.machines : n => m.address } }
output "public" { value = { for n, m in aws_instance.m : n => m.public_ip } }
