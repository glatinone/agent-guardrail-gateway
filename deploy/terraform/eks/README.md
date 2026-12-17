# EKS for agent-guardrail-gateway

Builds the AWS side of the reference deployment:

- VPC over 3 AZs: one private and one public subnet per AZ, NAT per AZ by default (`single_nat_gateway = true` to save money at the cost of AZ isolation).
- EKS cluster (`terraform-aws-modules/eks` 20.37.2) with a CPU managed node group in the private subnets of all three AZs. The gateway (control plane, admin console, data path) runs here.
- Optional GPU managed node group for the detector (inference data plane): `gpu_nodes > 0`, `g5.xlarge` / `g6.xlarge`, AL2023 NVIDIA AMI, label `nvidia.com/gpu.present=true`, taint `nvidia.com/gpu=true:NoSchedule`. The Helm chart's `detector.gpu.*` values match these.
- VPC CNI with NetworkPolicy enforcement on, so the chart's policies (detector reachable only from the gateway, admin port only from the admin CIDR) are enforced.
- An IRSA role for the gateway service account that allows `bedrock:InvokeModel` on `bedrock_model_arns` and nothing else.

Versions are pinned: AWS provider `>= 5.95, < 6.0`, VPC module `5.21.0`, EKS module `20.37.2`.

## Apply

```bash
cd deploy/terraform/eks
terraform init
terraform apply \
  -var 'region=ap-southeast-1' \
  -var 'cluster_endpoint_public_access_cidrs=["203.0.113.10/32"]' \
  -var 'bedrock_model_arns=["arn:aws:bedrock:ap-southeast-1::foundation-model/anthropic.claude-3-5-sonnet-20240620-v1:0"]' \
  -var 'gpu_nodes=3'
$(terraform output -raw kubeconfig_command)
```

GPU nodes also need the NVIDIA device plugin so `nvidia.com/gpu` shows up as allocatable:

```bash
helm repo add nvdp https://nvidia.github.io/k8s-device-plugin
helm upgrade --install nvdp nvdp/nvidia-device-plugin -n kube-system \
  --set-json 'tolerations=[{"key":"nvidia.com/gpu","operator":"Exists","effect":"NoSchedule"}]'
```

Ingress for the data path and the admin console uses the AWS Load Balancer Controller (`className: alb`); install it per the AWS docs before enabling the ingresses.

Then install the chart with the role ARN from `terraform output gateway_role_arn` in `values-eks.yaml`:

```bash
helm upgrade --install guardrail ../../helm/agent-guardrail -n agent-guardrail --create-namespace \
  -f ../../helm/agent-guardrail/values-eks.yaml \
  --set-string 'gateway.serviceAccount.annotations.eks\.amazonaws\.com/role-arn'="$(terraform output -raw gateway_role_arn)"
```

The default `bedrock_service_accounts` matches release name `guardrail`. If LiteLLM (the AI Gateway) makes the Bedrock calls in your setup, add its service account to `bedrock_service_accounts` and give it the same annotation.

## Destroy

```bash
helm uninstall guardrail -n agent-guardrail   # removes the ALBs the controller created
terraform destroy
```

Uninstall the chart first. Load balancers created by the controller are not in Terraform state and block VPC deletion.

## Cost

Rough on-demand list prices in us-east-1 at the time of writing; check the AWS Pricing Calculator for your region.

| Item | Default | Approx. per month |
| --- | --- | --- |
| EKS control plane | 1 cluster | $73 |
| CPU nodes | 3 x m6i.large | $210 |
| NAT gateways | 3 (one per AZ) | $100 plus data processing |
| GPU nodes | 0 (each g5.xlarge about $730, g6.xlarge about $590) | $0 |

The default stack is about $380 a month before data transfer and Bedrock usage. Three GPU nodes add roughly $1,800 to $2,200. `single_nat_gateway = true` saves about $65. Run `terraform destroy` when you are done testing.
