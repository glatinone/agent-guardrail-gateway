# IRSA role for the gateway service account: bedrock:InvokeModel on the listed models only.

data "aws_iam_policy_document" "bedrock_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [module.eks.oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${module.eks.oidc_provider}:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "${module.eks.oidc_provider}:sub"
      values   = [for sa in var.bedrock_service_accounts : "system:serviceaccount:${var.guardrail_namespace}:${sa}"]
    }
  }
}

data "aws_iam_policy_document" "bedrock_invoke" {
  statement {
    sid       = "InvokeListedModelsOnly"
    actions   = ["bedrock:InvokeModel"]
    resources = var.bedrock_model_arns
  }
}

resource "aws_iam_role" "gateway" {
  name               = "${var.name}-bedrock"
  assume_role_policy = data.aws_iam_policy_document.bedrock_assume.json
}

resource "aws_iam_role_policy" "gateway_bedrock" {
  name   = "bedrock-invoke"
  role   = aws_iam_role.gateway.id
  policy = data.aws_iam_policy_document.bedrock_invoke.json
}
