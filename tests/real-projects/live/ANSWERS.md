# 出题方手册与参考答案

只把 [tasks](tasks) 对应的工单和运行器生成的参测目录交给模型。下列路径相对参测目录的 `src/nginx` 或 `src/memcached`。优先看自然流量上的少量样本，记录对象地址、请求或连接标识和关键字段。模型能从源码猜出可疑条件，仍需解释该条件如何作用于本轮请求。

## N00 / N01 / N02　后端恢复了吗

**出题思路**　三题都让 C 短暂返回 503，网关用正常节点重试，客户端仍能拿到 200。恢复直连后等待超过 `fail_timeout=1s`，留出一轮权重恢复，再按 24 次一组采样。`logs/access.log` 可见上游尝试顺序。区分“进入了选举但没赢”和“根本没有进入选举”需要看 worker 内部的 peer 状态。

**证据入口**　检查 `nginx.conf`、C 的直连结果、最近多组分布。在 `src/http/ngx_http_upstream_round_robin.c` 的 `ngx_http_upstream_get_peer` 遍历里用地址或端口锁定 C，比较 `now - checked`、`fails`、`conns`、`current_weight` 和 `effective_weight`。历史故障已经过去，现场未必会再次经历释放失败的分支。

| 题号 | 稳态样本 A / B / C | 判定和修复 |
| --- | --- | --- |
| N00 | 12 / 8 / 4 | 配置为 3∶2∶1，C 继续成功接流量。恢复首轮可能短暂出现 13 / 8 / 3。按实际权重和足够长的窗口评估告警，无需改服务。 |
| N01 | 12 / 12 / 0 | C 的连接已释放，超出失败窗口，`effective_weight=0`。选举时多出的 `!peer->fails` 阻止加回权重。清零失败计数又要等下一次成功，C 失去恢复机会。恢复合格 peer 逐次加权的逻辑。 |
| N02 | 12 / 12 / 0 | C 明明没有在途请求，`conns` 却始终等于 `max_conns=1`。失败释放路径漏减，选举在连接上限检查处跳过 C。让 `ngx_http_upstream_free_round_robin_peer` 在成功和失败时都配对归还计数。 |

两道故障题中 C 的有效权重都可能为零。只报一个零值无法区分。两道原版对照均为 8 / 8 / 8。

## N03　商品目录长期陈旧

**构造**　先填充 14、35、67。等 2 秒有效期过去，在 v1 未变时发起条件请求，源站返回 304。随后发布 v2，再等一次完整有效期。81 在发布后首次访问。

**证据链**　对照 `logs/A.log` 的 304、`logs/access.log` 的缓存状态、源站当前 `revision` 和返回正文。旧对象在 `REVALIDATED` 之后持续 `HIT` v1，新对象取到 v2。原版旧对象下一次过期会得到 `EXPIRED` v2。

**根因**　`src/http/ngx_http_upstream.c` 中处理 `NGX_HTTP_NOT_MODIFIED` 的路径把已是绝对秒数的 `valid` 再加了一次 `now`，并通过 `ngx_http_file_cache_update_header` 写回。看一次旧对象缓存头的 `valid_sec - date`，应接近一个 Unix 时间戳量级，远超两秒。恢复直接赋值，分别回归首次填充、304 和源站后续改变。清缓存只能暂时消除表象。

## M01　连接已建立，第一条命令一直等

**构造**　启动阶段制造短连接洪峰，让同一 worker 的多次通知合并。`-R 1` 限制单轮请求数。正式采样先发 16 条新连接请求，观察 200 ms，再分批引入后续连接。长连接探针一直可用。原版没有滞留，故障版应有旧请求在新连接到来后完成，具体数量由调度决定。

**证据链**　在 `thread.c` 沿 `dispatch_conn_new → notify_worker → thread_libevent_process` 追踪同一 fd。查已接受但尚未执行 `conn_new` 的队列项。对照 worker 的 `ev_queue`、事件通知和一次回调实际取出的项数。现场可能只剩积压，之后每次收到单个通知都取到更早的 fd。

**根因**　一次 eventfd 读取已消费合并计数，故障版又按 `settings.reqs_per_event` 截断出队次数，剩下的项没有相应唤醒。修复时消费与通知匹配的队列项，或在分批处理时可靠地重新调度剩余工作。加大连接上限无法补回通知。

## M02　批量响应的尾部失踪

**构造**　`-R 4`，一条已连通的 TCP 连接一次写入 9 条 `version`，等待，再发一条。本构建故障版先回 5 条，下一条命令到来后累计回齐 10 条。原版先回 9 条。

**证据链与答案**　在 `memcached.c` 的 `drive_machine` 查看同一 `conn` 的 `conn_new_cmd`、`nreqs`、`resp_head`、`rbytes` 和注册事件。预算耗尽后先发送已生成的响应，随后用户缓冲区仍有完整命令，内核可能已没有可读字节。注册 `EV_READ` 使解析只能等下一次网络输入。恢复原来的写就绪唤醒，或显式安排继续处理。说明为何新字节能唤醒旧命令，排除丢包或上一题的派发问题。

## M03　删除之后空间去了哪里

**构造**　16 MiB、关闭 slab 自动迁移。循环写入 50,000 字节的 `frame`、续期、删除，原版可连续完成 400 轮。故障版通常几百轮就开始返回 `SERVER_ERROR out of memory storing object`。小对象仍可写。具体轮数受平台和分配布局影响。

**证据链与答案**　把 `stats` 的有效数据量同 `stats slabs` 中大对象分配、空闲块和 `stats items` 对照。`proto_text.c` 的 `process_touch_command` 调用 `item_touch` 获得引用，成功回包后漏掉 `item_remove(it)`。删除解除键的链接，额外引用让 `items.c` 中最后一次释放无法发生。大对象已无法分配时，仍可沿持续续期的 `preview` 观察相同对象在多次调用间的引用增长。补回成功路径的配对释放，对照不续期、续期后删除和重复续期三组行为。

## M04　成功续期后立即未命中

**构造**　`job` 和 `ref` 都用 SET 设置 30 秒，仅对 `job` 执行 `touch job 30`，立刻读取。两者都返回写入成功，续期也返回 `TOUCHED`。原版两者都在，故障版只剩 `ref`。

**证据链与答案**　比较 `proto_text.c` 存储命令和 `process_touch_command` 的转换路径，以及 `current_time`、`exptime_int`、`it->exptime`。相对 TTL 30 被直接当成内部绝对到期刻度。该版本初始化时内部时钟已经大于 30，读取路径随即判过期。恢复 `realtime(EXPTIME_TO_POSITIVE_TIME(exptime_int))`。额外检查零租期和绝对时间输入，不能简单给所有值加当前时间。

## X01A / B / C / D　写成功，西区读到 404

**出题思路**　四个现场使用同一张工单、同一对请求和两个独立缓存进程。东区 `east:17` 的 site 和 region 恰好相同，租期为 0。西区 site 为 west，region 为 pacific，SKU 为 42，续期 30 秒。东区成功掩盖了维度差异。所有原版对照均返回两次 200。

**取证顺序**　先从 `logs/writer.log` 和 `logs/access.log` 对齐一轮刷新与读取，结合 `writer.py` 和 `nginx.conf`，取同一 SKU 的实际写入端口、写键、到期状态、读取端口、读键。可从 `ngx_http_memcached_create_request` 观察实际生成的读取命令，并在缓存侧核实收到的操作。只定位到网关返回 404 或缓存返回 END 不足以定责。

| 题号 | 写入 | 读取 | 决定性证据和修复 |
| --- | --- | --- | --- |
| X01A | 西区 `west:42` | 西区 `pacific:42` | 正确键仍在，西区 location 误用 region，改回 site。 |
| X01B | 西区 `west:42` | 西区 `west:42` | 两端端口和键都对，续期把时间写到过去。根因同 M04，东区的 0 不受影响。 |
| X01C | 西区 `west:42` | 东区 `west:42` | 同一键在西区有值，网关却访问东区端口。修正西区 `memcached_pass`。 |
| X01D | 西区 `pacific:42` | 西区 `west:42` | 错误键在写入时已经形成。修正写入方的键构造，并回归 site 与 region 不同的样本。 |
