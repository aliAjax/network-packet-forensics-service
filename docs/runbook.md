# Runbook

检查 `/healthz` 和 `/readyz`；异常包会被拒绝并返回稳定 code。上传超限时检查客户端分片与 body limit。案件封存失败首先检查证据链断裂，再检查是否有并发写入。收到 SIGTERM 后服务等待正在处理的 HTTP 请求最多 10 秒。
