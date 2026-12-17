variable "region" {
  description = "AWS region. Must have at least 3 AZs and Bedrock access for the chosen models."
  type        = string
  default     = "ap-southeast-1"
}

variable "name" {
  description = "Name prefix for the VPC, cluster and IAM role."
  type        = string
  default     = "agent-guardrail"
}

variable "cluster_version" {
  description = "EKS Kubernetes version."
  type        = string
  default     = "1.32"
}

variable "vpc_cidr" {
  description = "VPC CIDR. Private and public subnets are carved from it, one per AZ."
  type        = string
  default     = "10.0.0.0/16"
}

variable "cpu_instance_types" {
  description = "Instance types for the CPU node group (gateway, control plane, system pods)."
  type        = list(string)
  default     = ["m6i.large", "m7i.large"]
}

variable "cpu_nodes" {
  description = "Desired CPU nodes. Keep it a multiple of 3 so every AZ gets the same count."
  type        = number
  default     = 3
}

variable "gpu_nodes" {
  description = "Desired GPU nodes for the detector (inference data plane). 0 = no GPU node group."
  type        = number
  default     = 0
}

variable "gpu_instance_types" {
  description = "GPU instance types (NVIDIA A10G / L4)."
  type        = list(string)
  default     = ["g5.xlarge", "g6.xlarge"]
}

variable "single_nat_gateway" {
  description = "One NAT gateway for all AZs (cheaper) instead of one per AZ (survives an AZ outage)."
  type        = bool
  default     = false
}

variable "cluster_endpoint_public_access_cidrs" {
  description = "CIDRs allowed to reach the public EKS API endpoint. Empty list = private endpoint only."
  type        = list(string)
  default     = []
}

variable "guardrail_namespace" {
  description = "Namespace the Helm chart is installed in."
  type        = string
  default     = "agent-guardrail"
}

variable "bedrock_service_accounts" {
  description = "Service accounts (in guardrail_namespace) allowed to assume the Bedrock role."
  type        = list(string)
  default     = ["guardrail-agent-guardrail-gateway"]
}

variable "bedrock_model_arns" {
  description = "Foundation model or inference profile ARNs the gateway role may invoke. Nothing else is allowed."
  type        = list(string)
  default = [
    "arn:aws:bedrock:ap-southeast-1::foundation-model/anthropic.claude-3-5-sonnet-20240620-v1:0",
  ]

  validation {
    condition     = length(var.bedrock_model_arns) > 0 && alltrue([for a in var.bedrock_model_arns : startswith(a, "arn:aws:bedrock:")])
    error_message = "bedrock_model_arns must be a non-empty list of Bedrock ARNs (no wildcards across services)."
  }
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default = {
    project    = "agent-guardrail-gateway"
    managed-by = "terraform"
  }
}
