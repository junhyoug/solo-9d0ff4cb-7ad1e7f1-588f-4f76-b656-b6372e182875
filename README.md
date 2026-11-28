# 归档查看器 · Range 缓存代理 + 诊断 ZIP 按需取件

归档查看器读取诊断 ZIP 内单个文件时只需少数字节段。本项目用 FastAPI
实现两个协同服务：

1. **Range 缓存代理**：按源站当前的**强 ETag**定位缓存版本，只回源补齐
   本次请求缺失的字节区间，校验通过后才返回 `206`、强 ETag 与
   `Content-Range`。
2. **诊断 ZIP 取件 API（`POST /zip/pick`）**：传入源站 ZIP 路径和包内
   文件名，只读取定位目录所需的尾部 / 中央目录和被选中条目，校验后打成
   新的 ZIP，完整保留包内路径与解压内容。全程不下载整包。

## 组件

| 组件 | 文件 | 端口 | 说明 |
| --- | --- | --- | --- |
| 样例源站 | `app/origin_server.py` | 8080 | 20 KB 样例文件 + 可换版诊断 ZIP + 畸形 ZIP 夹具；强 ETag、单段 Range、If-Range、延迟 / 坏包 / 换 ETag / 比特翻转注入、回源记录 |
| 缓存代理 | `app/proxy_server.py` | 8000 | 分段缓存、缺段回源、严格校验、`/zip/pick` 取件 API |
| 取件逻辑 | `app/zip_picker.py` | — | EOCD / 中央目录解析、条目校验、新 ZIP 重打包 |
| 字节段工具 | `app/range_cache.py`、`app/zip_common.py` | — | 无网络依赖的纯函数 |

## 启动（Docker Compose）

```bash
docker compose up --build
# 代理:   http://localhost:8000/docs
# 源站:   http://localhost:8080/docs
```

无 Docker 守护进程的环境可用等价的本地进程方式（依赖装在工作区用户目录）：

```bash
./scripts/dev_server.sh start   # stop|restart|status
```

## 诊断 ZIP 取件 API

### 请求

```http
POST /zip/pick
Content-Type: application/json

{
  "path": "/zips/diagnostic.zip",
  "members": ["diag/manifest.txt", "diag/logs/boot.log"]
}
```

* `path`：源站上 ZIP 的绝对路径（源站 ZIP 可通过 `POST /__admin/version`
  换版，ETag 随之变化）。
* `members`：包内文件名（UTF-8 路径），顺序与去重后保留；新 ZIP 按此
  顺序包含同名条目。

### 成功响应

`200 application/zip`，附件名 `picked.zip`，响应头附带取件元数据：

| 响应头 | 含义 |
| --- | --- |
| `X-Source-ETag` | 本次取件全程钉住的源站**强 ETag** |
| `X-Source-Path` | 源站 ZIP 路径 |
| `X-Extracted-Bytes` | 所选条目解压后合计字节 |
| `X-Upstream-Range-Requests` | 本次实际发出的 Range 回源次数（缓存命中不计） |
| `X-Cache-Hits` | 本次从同版缓存读取的区间次数 |

### 取件协议与限制（全部强制校验）

* **只支持单卷、无注释的非 ZIP64 归档**：发现 ZIP64 哨兵 / Zip64 extra
  字段、多卷标记、归档注释或条目注释即拒绝（`400`，带 `reason`）。
* **所选条目必须未加密且为存储（0）或 Deflate（8）**；Deflate64 等其他
  压缩方式、数据描述符流式条目一律拒绝。
* **解压后合计最多 8 MiB**（`ZIP_MAX_EXTRACTED_BYTES` 可调），超出返回
  `413 extracted_size_limit`，且在校验任何条目数据**之前**判定。
* **只读必要字节**：先读尾部定位 EOCD，再读中央目录，最后读选中条目的
  本地头与压缩载荷；同版缓存先命中，缺段才发 `Range`。
* **强 ETag 钉版**：取件开始时 HEAD 确认的强 ETag 用于所有后续 Range 的
  `If-Range` 与回包 ETag 比对；目录和条目都按该版本读取。
* **Range 回源收到 200 立即拒绝**：表示源站已换版，代理在读完整个新包
  之前中止流并返回 `409 version_changed`，不交付残包。
* **条目逐项校验**：本地头与中央目录的名称 / 方法 / 标志 / 尺寸 / CRC
  必须一致；Deflate 数据必须能完整解压，长度与 CRC-32 逐字节核对。
  任一失败返回 `400`（`entry_crc_failed` / `entry_size_mismatch` /
  `entry_inflation_failed` 等），并作废该路径下已缓存的可疑字节，绝不
  输出半成品 ZIP。
* 换版、缺文件（`404 entry_not_found`）、条目校验失败均返回 JSON 错误体
  （含稳定 `reason` 与英文 `detail`），不会返回部分归档。
* 输出 ZIP 为全新的经典非 ZIP64、无注释归档，保留条目路径、压缩方式、
  CRC、DOS 时间与外部属性；空文件条目同样保留。

### 拒绝原因（响应体 `reason`）速查

| reason | 状态码 | 触发条件 |
| --- | --- | --- |
| `version_changed` | 409 | 取件中源站换版（200 回 Range、ETag 不符的 206） |
| `entry_not_found` | 404 | 选中的包内文件不存在 |
| `archive_not_found` | 404 | 源站 ZIP 消失 |
| `extracted_size_limit` | 413 | 选中条目解压合计超过 8 MiB |
| `zip64_unsupported` / `multivolume_unsupported` / `archive_comment_unsupported` / `entry_comment_unsupported` | 400 | 归档形态不支持 |
| `encrypted_entry_unsupported` / `compression_unsupported` / `data_descriptor_unsupported` | 400 | 条目特性不支持 |
| `entry_crc_failed` / `entry_inflation_failed` / `entry_size_mismatch` / `bad_local_header` | 400 | 条目校验失败，残包不交付且缓存作废 |
| `bad_content_range` / `upstream_unreachable` | 502/504 | 回源回包异常或源站不可达 |

## 缓存与回源语义（通用 Range 代理）

- **按 `(路径, 强 ETag)` 分版本缓存**：换版后旧版本缓存仍保留，回滚可直接命中。
- **分段存储**：每个版本维护有序字节段列表，自动合并相邻/重叠段。
- **只补缺失区间**：请求区间已完全覆盖 → `X-Cache: HIT`；部分覆盖 →
  `PARTIAL`，仅对缺口发 Range；完全没有 → `MISS`。
- **慢回源不阻塞命中请求**；相同 `(路径, ETag, 起, 止)` 的在途补段合并。
- **严格校验后才入缓存**：必须是 `206`、ETag 完全一致、`Content-Range`
  与响应体长度逐字节吻合；通用 GET 路径对 If-Range 失配的 `200` 会校验
  后整体入缓存并按新版本作答（取件 API 则按上面的规则直接拒绝）。
- 仅支持单段 `Range`；多段或语法错误 `400`，超界 `416`。

## 源站管理接口（`/__admin`）

| 接口 | 作用 |
| --- | --- |
| `POST /__admin/version` `{"version": N}` | 切换版本（样例文件与诊断 ZIP 的 ETag 同时变化；返回 `etag`/`sample_etag`/`zip_etag`） |
| `POST /__admin/delay` `{"seconds": S, "count": C}` | Range 回复延迟；`count=0` 表示每次都延迟 |
| `POST /__admin/corrupt` `{"count": N}` | 接下来 N 个 206 的响应体长度与 Content-Range 不符 |
| `POST /__admin/wrong-etag` `{"count": N}` | 接下来 N 个 206 携带不一致的强 ETag |
| `POST /__admin/bitflip` `{"count": N, "offset": O}` | 接下来 N 个覆盖包内偏移 O 的 206 翻转该字节（驱动 CRC 失败用例） |
| `GET /__admin/requests` · `DELETE /__admin/requests` | 查询 / 清空源站实际收到的每条请求（含 Range、If-Range、状态、备注） |
| `GET /__admin/state` | 当前版本、两类 ETag、注入预算、诊断 ZIP 大小 |

源站还提供畸形归档夹具：`/zips/malformed/{comment,multivolume,zip64,
encrypted,deflate64}`，每个只违反取件协议中的一条前置条件。

代理侧：`GET /__proxy/cache` 查看分段缓存，`POST /__proxy/cache/clear` 清空。

## 自测

```bash
./scripts/dev_server.sh start
python3 -I scripts/e2e_test.py        # 通用 Range 代理回归（42 项断言）
python3 -I scripts/zip_pick_e2e.py    # 取件 API 端到端（55 项断言）
```

取件套件覆盖：冷启动只回源尾部 / 目录 / 选中条目、二次取件零回源、
按需取未选成员只补该成员区间、8 MiB 上限（恰好 8 MiB 放行、超出 413）、
缺条目、五类畸形归档、未知 ZIP、空 / 重复成员、比特翻转导致的完整性
失败与缓存作废、换版后按新 ETag 取件且两版缓存共存、**取段中换版
返回 409 且不交付残包**、错误 ETag 的 206 同样 409、失败后恢复取件。
下载的归档只写入临时目录并用标准库 `zipfile` 只读打开，从不执行。

## 可配置环境变量（代理）

| 变量 | 默认 | 含义 |
| --- | --- | --- |
| `UPSTREAM_BASE` | `http://origin:8080` | 源站基址 |
| `UPSTREAM_TIMEOUT` | `30` | 单次回源超时（秒） |
| `MAX_VERSIONS_PER_FILE` | `5` | 每文件保留的版本数，LRU 淘汰 |
| `MAX_CACHE_BYTES` | Compose 中 `67108864`（64 MiB） | 缓存字节上限，按最久未访问淘汰 |
| `ZIP_MAX_EXTRACTED_BYTES` | `8388608`（8 MiB） | 单次取件解压后总字节上限 |
| `ZIP_TAIL_READ_BYTES` | `65536` | 定位 EOCD 读取的尾部窗口 |
