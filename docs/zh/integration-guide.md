# inkson 集成指南

## 注册 push 设备

1. 从平台 SDK 取得推送凭据，按目标提供商要求保留其格式。
2. 构造 `PushDeviceConfig`，其中 `device_id`、`credential`（借用本次注册的平台令牌与类型）、
   `app_id` 来自 host。Android 国内 OEM 路由可同时提供
   `domestic_app_id`。
3. 为每个网关构造 `GatewayBinding`，再调用
   `build_register_device_request(&config, &binding, &prefs)`。
4. 通过 `ArkretPushClient` 或 host 自己的 HTTP 栈，只向已登录账户自己的
   Station 发送请求。Gateway URL 只进入注册字段，不是客户端 HTTP 目标。

Bugle 说明：host 仍负责华为/小米/OPPO/vivo/HONOR/HarmonyOS/JPush SDK
接入和 token 获取。chime 只负责 wire shape。app id 解析走
`GatewayBinding::resolve_app_id`；Android Bugle 路由优先 `domestic_app_id`。

客户端不得直连 Gateway 读取 `ServiceDescribe`、VAPID 或 provider endpoint，
也不得把 bearer/session grant 转发给 Gateway。Gateway capability 与 durable
receipt 由 Station 侧 handoff 编排验证。

## 入站唤醒

每个安装保留一个 `WakeupCoordinator`，使用同一单调时钟的相对时间。默认 `aggressive_wakeup_threshold` 为每 60 秒 30 次，可通过 `new` 配置。将去掉平台信封的盲唤醒传给 `receive`。`Sync` 时从可信 Station 同步全部待处理事件，`ScheduleBatch` 时只设置一个到期调用 `flush_due` 的计时器，`Coalesced` 时保持原计时器。通知内容不作为事件或授权依据。

注册通过 `with_dpop_session` 提供异步签名器。宿主保管持有密钥和令牌，每次请求均为目标地址和当前授权生成新证明。
