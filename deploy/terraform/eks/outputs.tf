output "cluster_name" {
  value = module.eks.cluster_name
}

output "cluster_endpoint" {
  value = module.eks.cluster_endpoint
}

output "region" {
  value = var.region
}

output "azs" {
  value = local.azs
}

output "vpc_id" {
  value = module.vpc.vpc_id
}

output "vpc_cidr" {
  value = var.vpc_cidr
}

output "private_subnets" {
  value = module.vpc.private_subnets
}

output "gateway_role_arn" {
  description = "Put this in values-eks.yaml at gateway.serviceAccount.annotations[eks.amazonaws.com/role-arn]."
  value       = aws_iam_role.gateway.arn
}

output "kubeconfig_command" {
  value = "aws eks update-kubeconfig --region ${var.region} --name ${module.eks.cluster_name}"
}
