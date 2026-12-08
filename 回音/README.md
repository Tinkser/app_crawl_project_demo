# 回音笔记：接口测试与 Frida 调试

本目录保留 Python 接口测试、签名复现、Frida 调试脚本和已有分析记录。整理日期：2026-12-08。本说明依据当前脚本与历史记录编写；本次未连接设备、未重新执行接口请求，也未重新分析 APK 或 native 二进制。

## 文件用途

| 文件 | 用途 |
| --- | --- |
| `main.py` | 当前接口测试入口，计算签名并请求广场列表接口 |
| `sign_repro.py` | 独立签名实现，包含 `123456` 的离线断言 |
| `verify.py` | 打印签名输入、对比可选抓包签名，再发送接口请求 |
| `brute_sign.py` | 使用固定历史样本比较签名拼接与摘要候选方案 |
| `main.baseline.py`、`rollback-test.py` | 历史基线与回滚测试副本 |
| `ROLLBACK.sh` | 实际为 Python 脚本，将基线复制到目标文件；默认覆盖 `main.py` |
| `frida_spawn.py` | 启动目标应用并跟踪主进程与子进程，加载 `hook_sign.js` |
| `attach_fast.py` | 轮询并附加目标 `:core` 进程，加载 `hook_sign.js` |
| `hook_sign.js` | Java、JNI 和 MD5 调试采样脚本，包含类加载器查找及反检测相关逻辑 |
| `frida_test.js` | 精简 Java `signFirst` Hook 片段，需要 Java VM 与目标类已就绪 |
| `call_native_123456.js` | 调用 native `signFirst`，采样固定输入 `123456` 的结果 |
| `VERIFICATION.txt`、`DIFF_FILE.txt` | 原始历史验证记录，原样保留 |

## 运行与依赖

使用支持 `dict[str, object]` 类型标注的 Python 3.9 或更高版本。接口脚本依赖 `requests`；Python Frida 启动器依赖 `frida`，设备侧需具备匹配的 Frida 环境。按需安装 `frida-tools` 使用命令行客户端。

在本目录执行离线签名检查：

```powershell
python sign_repro.py
```

执行接口测试会发送真实网络请求，运行前检查脚本中的账号、设备参数和令牌：

```powershell
python main.py
```

`verify.py` 支持 `HEARTVOICE_DEVICE_DATE`、`HEARTVOICE_DEVICE_ID`、`HEARTVOICE_USER_TOKEN`、`HEARTVOICE_REQUEST_ID`、`HEARTVOICE_CAPTURED_SIGN` 环境变量。当前版本的 `HEARTVOICE_DEVICE_DATE` 默认是空字符串，未实现自动读取设备时间；应先设置合适的毫秒时间戳。`main.py` 当前使用本机时间及硬编码参数，未读取这些环境变量。

设备连接及目标调试环境准备完成后，可选择一种启动方式：

```powershell
python frida_spawn.py
# 或附加已运行的 core 进程
python attach_fast.py
```

现有 Frida 脚本混用了不同版本的 API，是否兼容当前安装版本需另行实机验证。`frida_spawn.py` 的退出分支引用了作用域中未定义的 `session`，按 Ctrl+C 时可能报错；此次整理未修改调试代码。

## 当前签名实现

证据文件：`main.py` 的 `get_sign`，以及 `sign_repro.py` 的 `canonical_query`、`signing_key`、`make_sign`。

1. 参数按键排序，值通过 `quote_plus(..., safe='')` 编码，再用 `&` 连接成字符串 `value`。
2. 根据 `len(value)` 选择短、中、长三组固定 salt：长度小于 6、6 至 10、大于 10。
3. 令 `source = value + '|' + salt`，计算 `first = MD5_UTF8(source)`，结果为小写十六进制字符串。
4. 长度大于 10 时，返回 `MD5_UTF8(source + first)`；其余返回 `first`。

调用签名函数时应传入不含 `sign` 的参数。当前辅助函数不会自动排除已有 `sign` 字段。代码按 Python 字符数选择分支，非 ASCII 输入是否与 native 行为一致尚未重新验证。

离线固定样本：`make_sign('123456')` 预期为 `0af9cdc4ad6a1e6b53382e9c5df4b1eb`。

## 证据、结论与复现路径

| 证据 | 可支持的结论 | 复现路径 |
| --- | --- | --- |
| `sign_repro.py` 与 `main.py` | 当前 Python 实现包含长输入两轮摘要分支 | 阅读签名函数，运行离线检查 |
| `hook_sign.js` | 调试脚本尝试观测 `checkString`、`signFirst`、`signSecond` 和 `doMd5Op` | 在匹配设备与 Frida 环境中运行启动器 |
| `call_native_123456.js` | 已保存固定 native 输入的采样方法 | 目标库加载后运行该调试脚本 |
| `VERIFICATION.txt` | 历史记录称曾得到 HTTP 200、JSON code=0，并观察到长输入追加首轮摘要 | 使用有效测试参数重新执行 `verify.py` 才能确认当前接口结果 |

历史记录中的路径指向旧目录 `PythonProject3/360`，其对设备时间读取和环境变量的描述与当前 `main.py` 不一致。历史成功结果仅作为已有记录，不代表本次或当前环境已验证成功。

## 归档与恢复

此次整理将 APK、DEX、反编译目录、native 样本和设备数据移至项目旁的 `回音笔记_原始材料归档_20261208`，保留原有文件名与目录结构。归档位置及逐项清单见 `ARCHIVE_MANIFEST.txt`。需要继续分析时，可从归档将对应条目移回本目录。

现有脚本和历史记录可能含真实账号参数及令牌；本 README 不重复这些值，脚本内容此次保持原样。
