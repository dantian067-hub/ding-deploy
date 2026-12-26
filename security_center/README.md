# 鼎 V4.1 企业威胁检查中心 — 独立预验收模块

2026-12-27。此目录为独立开发分支上的静态检测模块，未接到现有机器人轮询、消息处理、私聊发送或生产数据库。只处理管理员明确提交的企业文件、链接及图片。未改变原 ZIP、原功能、生产配置及数据。线上服务实际代码存于受保护变量，不能从当前授权接口读取；归档源为 V1.2，不能视为当前 V4.1 线上源码。

## 实际已实现
- 对明确选择的普通文件计算 SHA-256；拒绝符号链接及超限文件；通过系统 file/libmagic 识别 MIME，提醒扩展名不一致及可疑可执行类型。不运行或修改输入文件。
- ZIP 仅检查目录元数据，限制文件数、声明解压总量，识别异常路径、嵌套归档、加密成员及异常压缩比，不解压。元数据检查不等于病毒扫描。
- URL 纯本地解析、短链未知目标提醒、用户信息和字面 IP 等复核提示，可精确匹配由管理员提供且在有效期内的合规情报快照。绝不对目标 URL 发起网络请求，不记录完整 URL 或查询参数。
- ClamAV 和 YARA-X 可选本地接入代码；ClamAV 未安装、YARA-X 未安装，实际引擎检测未验收。不自动下载恶意样本或提交用户数据。
- 图片仅在指定 PNG/JPEG 上运行本地 OCR 和可选 ZXing，提取 URL 后在本地匹配，返回指纹及风险元数据；不返回 OCR 原文。英文 OCR 实测通过，中文模型和 ZXing 未安装。
- 未发现风险不代表安全，所有输出为部分静态审核。缺设备、过期情报、超限、扫描异常时标记未完成，不伪装为已通过。

## 开发运行
在隔离本机安装 Pillow（图片模块需要）、file/libmagic（文件识别需要）。执行：
- python scanner.py file /path/to/explicitly-selected-file
- python scanner.py url --file /path/to/explicitly-selected-url.txt --intel /path/to/approved-local-intel.json
- python image_review.py /path/to/explicitly-selected.png --lang eng --intel /path/to/approved-local-intel.json
- python -m unittest -v

本地情报格式为 JSON 对象，含 Unix 秒 as_of、domains 列表和 urls 列表。需由管理员通过官方许可的数据渠道自行核验后提供，不自动访问疑似恶意网站。仅对确切匹配发出高风险提示供复核。未配置情报或无匹配并不意味着安全。

## 真实验收状态
- 归档 V1.2 原测试 32 项通过（含模拟 Telegram，不是生产回归）。
- 新增 10 项测试通过，包括真实 libmagic、真实英文 OCR、合成归档、保留原文件、URL 本地解析、虚构情报域名匹配及过期拒绝；没有使用或下载真实病毒。
- ClamAV/FreshClam、YARA-X、ZXing、中文 OCR、URLhaus/ThreatFox/PhishTank 官方情报同步、PostgreSQL、Ollama/Qwen、Telegram 实际私聊送达及自主 24 小时运行未验收。
- Railway ding-guardian 生产服务最后部署为 SUCCESS；备份列表为空，创建备份接口返回 INVALID_ARGUMENT。现有生产服务由 Docker 镜像与受保护变量加载，代码不能经当前 OAuth 接口读取。禁止替换现有启动方式、Token、数据库或数据卷；生产门禁关闭。

## 后续正式部署前的门禁
必须取得当前实际版本的源码和对应提交、验证可恢复的数据及配置备份、完成所有依赖/授权及真正的本地引擎测试（使用 EICAR 等安全样本）、在独立授权测试群验证机器人私聊通知及故障恢复、验证升级回归和回滚。只允许公开告知且授权的业务内容；不扫描个人设备、私人聊天或群外内容，不追踪群成员，无自动删帖、封禁或重大处置。未达到门禁条件时不得切换生产。
