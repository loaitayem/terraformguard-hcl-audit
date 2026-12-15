// Deliberately synthetic. Exercises TG-007 without using a live credential.
export const DEMO_SECRET = 'terraformguard-demo-only-violet-saturn-418';

const pinned = `terraform {
  required_version = "~> 1.9.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}`;

export const presets = [
  {
    id: 'exposed',
    label: 'Exposed SG + Wildcard IAM + Hardcoded Secret',
    summary: 'Public SSH, broad IAM permissions, and a synthetic credential with a missing sensitive annotation.',
    hcl: pinned + `

resource "aws_security_group" "ops" {
  name = "ops"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "ops" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

variable "db_password" {
  type    = string
  default = "${DEMO_SECRET}"
}

resource "aws_kms_key" "example" {
  description = "Application key"
}
`,
  },
  {
    id: 'database',
    label: 'Unencrypted Public RDS + IMDSv1 EC2',
    summary: 'Public database access, disabled storage encryption, weak recovery settings, and optional metadata tokens.',
    hcl: pinned + `

resource "aws_db_instance" "app" {
  engine                  = "postgres"
  instance_class          = "db.t4g.micro"
  allocated_storage       = 20
  storage_encrypted       = false
  publicly_accessible     = true
  deletion_protection     = false
  backup_retention_period = 0
  skip_final_snapshot     = true
}

resource "aws_instance" "worker" {
  ami           = var.worker_ami
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "optional"
  }
}
`,
  },
  {
    id: 'versions',
    label: 'Unpinned Providers + Local State + Weak TLS',
    summary: 'Open-ended version constraints, local Terraform state, and a legacy load balancer TLS policy.',
    hcl: `terraform {
  required_version = ">= 1.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
  backend "local" {
    path = "terraform.tfstate"
  }
}

resource "aws_lb_listener" "legacy" {
  load_balancer_arn = var.load_balancer_arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  default_action {
    type             = "forward"
    target_group_arn = var.target_group_arn
  }
}
`,
  },
  {
    id: 'hardened',
    label: 'Hardened CIS-Aligned AWS Stack',
    summary: 'Encrypted state and storage, private RDS, IMDSv2, scoped IAM, and KMS rotation. Illustrative HCL for the bundled checks.',
    hcl: pinned.replace('\n}', `
  backend "s3" {
    bucket         = "example-state-bucket"
    key            = "infra/example.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "example-state-locks"
  }
}`) + `

resource "aws_security_group" "ops" {
  name = "ops"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.10.8.0/24"]
  }
}

resource "aws_iam_policy" "artifact_read" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::example-builds/release.zip"
    }]
  })
}

resource "aws_db_instance" "app" {
  engine                    = "postgres"
  instance_class            = "db.t4g.micro"
  allocated_storage         = 20
  storage_encrypted         = true
  publicly_accessible       = false
  deletion_protection       = true
  backup_retention_period   = 7
  skip_final_snapshot       = false
  final_snapshot_identifier = "app-final"
}

resource "aws_instance" "worker" {
  ami           = var.worker_ami
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_kms_key" "example" {
  enable_key_rotation = true
}
`,
  },
];
