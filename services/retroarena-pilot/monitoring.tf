# No automatic subscriptions. Confirm the intended endpoint before cutover.
resource "aws_sns_topic" "alerts" {
  name              = local.name
  kms_master_key_id = aws_kms_key.pilot.arn
}
resource "aws_cloudwatch_metric_alarm" "health" {
  for_each = {
    Healthy         = { period = 300, evaluations = 2 }
    SnapshotSuccess = { period = 21600, evaluations = 2 }
  }
  alarm_name          = "${local.name}-${each.key}"
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = each.value.evaluations
  metric_name         = each.key
  namespace           = "RetroArena/Pilot"
  statistic           = "Minimum"
  period              = each.value.period
  threshold           = 1
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}
resource "aws_cloudwatch_metric_alarm" "instance" {
  alarm_name          = "${local.name}-ec2"
  namespace           = "AWS/EC2"
  metric_name         = "StatusCheckFailed"
  dimensions          = { InstanceId = aws_instance.pilot.id }
  comparison_operator = "GreaterThanOrEqualToThreshold"
  period              = 300
  evaluation_periods  = 2
  statistic           = "Maximum"
  threshold           = 1
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
output "alert_topic" {
  value = aws_sns_topic.alerts.arn
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ManageInAccount"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.account}:root" }
        Action    = ["SNS:GetTopicAttributes", "SNS:SetTopicAttributes", "SNS:AddPermission", "SNS:RemovePermission", "SNS:DeleteTopic", "SNS:Subscribe", "SNS:ListSubscriptionsByTopic", "SNS:Publish"]
        Resource  = aws_sns_topic.alerts.arn
      },
      {
        Sid       = "PilotAlarmsOnly"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "SNS:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account }
          ArnLike      = { "aws:SourceArn" = "arn:aws:cloudwatch:us-east-1:${local.account}:alarm:${local.name}-*" }
        }
      }
    ]
  })
}
