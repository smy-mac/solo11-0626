# Indexed Mesh Container

用 Python 3.11 标准库交换整数三角网格。网格中的顶点、属性、三角面和各角点顺序按原样保留。支持空网格、无面的网格、孤立顶点、重复顶点和面，以及退化面。有面的网格必须有顶点，每个角点必须引用一个已有顶点。属性缺席和存在但为空是两种不同状态。字节布局见 [FORMAT.md](FORMAT.md)。

```sh
python3 -B -m indexed_mesh_container encode model.imr --output model.imc
python3 -B -m indexed_mesh_container decode model.imc --output restored.imr
cat model.imr | python3 -B -m indexed_mesh_container encode - --output streamed.imc
cat model.imc | python3 -B -m indexed_mesh_container verify -
python3 -B -m indexed_mesh_container block model.imc --kind vertex --number 0 --output first.vertices
python3 -B -m indexed_mesh_container extract model.imc --list faces.bin --output subset.imc
```

`verify` 完整走解码路径并返回恢复原始数据的摘要；其它命令的摘要覆盖实际输出。`block` 输出原始连续记录，不加 IMR1 头，面索引保持全局编号。其 JSON 中 `scope` 为 `index_and_block`，并给出类型内零基块号和第一条记录的类型内序号。完整验证的范围为 `full`。失败时 stderr 提供 `category`、`role` 和适用的零基 `offset`，无法定位到输入字节的操作错误使用 `null`。

## 面提取

`extract` 从稳定的 IMC1 普通文件和一份清单交付可独立使用的 IMC1 v1 文件。清单是二进制文件，每个面号为一条 u32 小端零基编号，按工单顺序排列，最多 65,536 项；空清单交付合法空网格。产物的面按清单顺序排列，同一面号出现几次交付几次，角点顺序不变；被引用源顶点按源编号升序各保留一条记录（坐标与属性字节原样，缺席与空属性仍可区分），产物顶点编号从零连续。同一输入重复导出字节一致。

提取只读取源文件的固定头、固定尾、完整目录和含所选面及其实际引用顶点的块（含块头与 CRC），完整索引和这些所需块须通过全部结构、引用、属性与 CRC 检查；其余块正文或全流摘要损坏不影响交付。摘要 JSON 的 `scope` 为 `extract`，并给出 `source_bytes`、`source_intervals`（按逻辑字节偏移的实际读区间）和 `staging_peak`。清单、源文件和输出的错误分别以 `role` 为 `list`、`frame`、`output` 区分，源格式错误给出零基字节偏移。

## 同步接口

`Encoder(writer, limits)` 接收原始流，`writer(view)` 返回实际写出的字节数。`Decoder(receiver, limits)` 接收容器流，`receiver(kind, number, first, records)` 每次接收一个已完成结构和 CRC 校验的块，`kind` 取 1 或 2。接收器返回后才继续解析。全局目录、线上摘要和 EOF 只在全验结束时确认，调用方在此前应将块视为暂定。两类会话可调用 `feed(data)`、`finish()`，后者返回原始记录计数、连头字节数和 SHA-256。`drive(reader, session)` 从二进制读取器分块读到 EOF。`read_block(reader, kind, number, limits)` 对稳定可寻址流返回 `(raw_records, count)`。

一次失败使会话进入终态。`reset(new_callback)` 清空旧状态并开始新会话，`reset()` 则释放绑定并等待下一次带回调的 reset。回调在同一线程同步执行，不可重入同一实例；不同实例可交替使用。写入器需要立即消费视图，接收器如自行保留记录则由调用方负责这部分内存。会话不创建后台线程或工作队列。

`Limits` 的所有字段可以收紧，CLI 也接受各字段对应的 `--limit-字段名`，例如 `--limit-raw 1048576` 和 `--limit-seconds 5`。默认顶点与面各 65536，块总计 1024，单属性 256 字节，属性总量 8 MiB，组深度 4，每块组和属性项共 256 个。载荷上限 48 KiB，容器 16 MiB，原始输入或展开 12 MiB，I/O 切片 64 KiB，私有暂存 16 MiB。局部读按实际读量及选中块展开计费，仍预检头部可推导的全局规模及所有目录区间。进程只保留最多 1024 个块规划和 1024 个实际位置、约 17 KiB 的线上目录、一个当前块及前一回调的短期局部引用。单块最多 128 个记录，原始顶点块最多 34,560 字节，面块最多 1,536 字节。属性通过当前载荷的视图访问。瞬时还有若干当前块的拷贝和 Python 对象，输入 `feed` 使用调用方数据的视图；常态不保存整张网格。默认每项操作共享 60 秒单调时钟绝对期限。库在有界工作单元间检查期限，调用方为阻塞 I/O 或自定义回调配置硬期限，CLI 使用定时信号中断阻塞。

## 文件发布

使用受信任的本地父目录和同文件系统原子替换。调用方在操作期间保持输入文件与父目录稳定。实现依赖本地文件系统支持 `flock`、原子 `rename` 和文件、目录 `fsync`。同一目标名的合作进程通过持久锁文件互斥，争用立即失败。`.imc-private-` 为保留命名空间，锁文件常驻，一个目标至多有一个待回收暂存。持锁后检查暂存类型、所有者、权限和链接数，才能回收同一目标的遗留暂存。发布拒绝符号链接、非普通目标和与打开的输入具有相同设备号及 inode 的目标。

编码先对暂存执行正式全验，再和独立累加的原始字节长度、记录数及摘要比对。解码和局部读对暂存分块读回，比对输出长度和摘要。成功顺序是核验、同步暂存、原子替换、同步父目录。替换前异常或强杀保留旧目标（或继续缺席），可重新从源执行。替换后同步目录失败报告 `commit_uncertain`。

## 测试和基线

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/verify_baseline.py --report-dir /tmp/imc-evidence
```

基线离线编译 Python 源码至临时目录、执行测试并运行四轮负载。每轮两个独立工作进程，共用开始屏障，每个进程处理六个网格。生成规则见 `tests/reference.py` 的 `workload`。种子为 `90731 + 工作进程号 × 100 + 网格号`，网格类型依网格号对三取余，依次为相邻、极值随机、重复退化。每个网格有 1025 顶点和 1537 面，分别读末尾顶点块 8 和面块 12，并用面号清单 `1536, 127, 128, 32, 31, 0, 1536` 导出独立容器。`input_sha256` 按进程号、网格号顺序记录 IMR1 的 SHA-256。独立参考验证和生成在计时外，逐件核对每次导出的产物字节、实际返回的源字节与读区间。报告含每轮测量、完整测试及工作进程日志、实际平台和配额。吞吐取三轮中位数。峰值 RSS 由控制器直接 `wait4` 回收工作 PID 得到，取三轮六个 PID 中的单进程最大值。运行日期、宿主或镜像等缺少可确认信息时保留 `unknown`，Linux 作者测量与目标 Mac 环境分别看待。
