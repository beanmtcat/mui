# 服务器安全体检（设计）

目标：由管理员在面板里**手动发起**，检查服务器的安全状况，例如补丁有没有打、有没有已知漏洞、SSH 配置是否安全、有没有可疑账户或暴露在公网的服务、重要软件是什么版本。结果在面板里按「危险 / 需处理 / 注意 / 良好」分级展示，每一项都附上原因和修复方法。

**本期只做手动体检**：不做定时自动检测，也不推送 Telegram。定时体检和通知留到以后，见第 6 节。

和已有「主机安全」（入侵告警，见 `AGENT_IDS_REVIEW.md`）的分工：

| | 入侵告警（已有） | 安全体检（本文） |
| --- | --- | --- |
| 关注 | **正在发生的事**：登录成功、暴力破解、新开端口 | **配置和状态**：补丁、SSH 配置、账户、暴露面 |
| 频率 | 持续采集，实时推送 | 管理员点击「立即体检」时才执行 |
| 结果 | 事件流 | 最近一次的体检报告 |

两者放在同一个「主机安全」弹窗里，分两个标签页。

本文只写设计，不写代码；分四个阶段实现，一次只做一个（见第 9 节）。

---

## 1. 原则

1. **只读，不修复**：体检过程不改动服务器上的任何系统配置。修复由管理员按给出的命令手动执行；一键修复本期不做（阶段 D）。
2. **复用现有权限模型**：Agent 以非特权账户运行；需要 root 才能读的内容（`sshd -T`、`/etc/shadow`、各用户的 `authorized_keys`）通过 helper 新增的**只读**操作 `health.scan` 完成，和 `ids.poll` 一样不占用写锁。
3. **敏感数据不出机器**：不上报密码哈希、私钥、完整公钥和完整配置文件。公钥只报类型、指纹和截断后的注释；`shadow` 只报「哪些用户密码为空 / 被锁定」。
4. **按软件的来源选择判断方法**：
   - **发行版的包**（apt / apk 装的 OpenSSH、nginx、PostgreSQL 等）：以发行版安全通道为准，不按上游版本号判断。Debian / Ubuntu 会把安全修复回移到旧版本号上（例如 OpenSSH 8.9p1 打了 regreSSHion 补丁后仍叫 8.9p1），按上游版本号匹配 CVE 会大量误报。这类软件「有没有漏洞」= **有没有尚未安装的安全更新** + **系统是否还在安全支持期内** + **装了补丁但没重启**。
   - **上游直接发布的程序和容器镜像**（sing-box、Docker 里跑的 nginx / PostgreSQL 等）：没有发行版回移补丁这一层，上游版本号就是真实版本，可以按版本号判断是否过旧、是否停止维护、是否命中已知漏洞。见 2.6 节。
5. **少而准，不刷屏**：只检查确实有风险、并且管理员能处理的项目。「SSH 用的是 22 端口」这类无实际意义的项目不检查。
6. **出错不误报**：命令失败、超时、系统正在升级时，对应项目记为「未知」，不算通过，也不算失败。

---

## 2. 检查项

等级：**严重** > **高** > **中** > **低** > **提示**。每一项的结果是「通过 / 未通过 / 未知 / 不适用 / 已忽略」之一。

### 2.1 补丁与漏洞

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `patch.security` | 待安装的安全更新 | 有来自安全源的可升级包 | 涉及关键包（见下）为**高**，其余为**中** |
| `patch.reboot` | 已装补丁但未重启 | 存在 `/var/run/reboot-required`，或正在运行的内核比已安装的最新内核旧 | **中**；超过 14 天升为**高**（天数按 `/var/run/reboot-required` 的修改时间或新内核的安装时间计算，不依赖体检频率） |
| `patch.eol` | 系统是否仍在安全支持期 | 已过支持期 | **高**；距离到期不足 90 天为**低** |
| `patch.auto` | 自动安全更新 | Debian / Ubuntu 没有启用 unattended-upgrades | **低** |
| `patch.index` | 软件源数据是否新鲜 | 软件包索引超过 7 天未刷新 | **提示**（说明 `patch.security` 的结果可能不准） |

关键包：内核（`linux-image-*`）、`openssh-server`、`openssl` / `libssl*`、`libc6`、`sudo`、`systemd`、`polkit`，以及 Alpine 上对应的包。

各系统的检查方法：

| 系统 | 安全更新 | 需重启 | 自动更新 |
| --- | --- | --- | --- |
| Debian / Ubuntu | 用**独立的索引目录**刷新软件源后模拟升级（见下），按来源归档是否含 `-security` 过滤 | `/var/run/reboot-required`、`/var/run/reboot-required.pkgs`；`uname -r` 对比已安装的最新 `linux-image` | `unattended-upgrades` 已安装，`APT::Periodic::Unattended-Upgrade` 为 `1`，相关 timer 已启用 |
| Alpine | `apk` 用独立的缓存目录刷新索引后执行 `apk upgrade --simulate`；Alpine 没有单独的安全源，**所有**可升级包都按 `patch.security` 计算，关键包仍升为**高** | 正在运行的内核与已安装的 `linux-*` 包版本对比 | 不适用 |

**不动系统的软件源**：Debian / Ubuntu 刷新时用 `apt-get -o Dir::State::Lists=<helper 状态目录>/apt-lists -o Dir::Cache=<…>/apt-cache update`，模拟升级时带上同样的参数。这样既不会和系统自己的 `apt` / unattended-upgrades 抢锁，也不会改变系统的软件源状态。刷新最多 24 小时一次。系统的 dpkg 锁被占用（正在升级）时，本项记为「未知：系统正在安装更新」。

**支持期表放在面板里**，不随 Agent 发布。日常数据在阶段 B2 从 endoflife.date 在线拉取（见 2.7 节），下表是阶段 B 面板内置并按各发行版官方公告核对后的日期：

| 系统 | 安全支持截止 | 说明 / 出处 |
| --- | --- | --- |
| Ubuntu 22.04 | 2027-06-01 | 标准安全支持（不含 Ubuntu Pro / ESM）；来源：Ubuntu `release-cycle`、`distro-info-data/ubuntu.csv` |
| Ubuntu 24.04 | 2029-05-31 | 标准安全支持（不含 Ubuntu Pro / ESM）；来源：同上 |
| Ubuntu 26.04 | 2031-05-29 | 标准安全支持（不含 Ubuntu Pro / ESM）；来源：同上 |
| Debian 11 | 2026-08-31 | 含 Debian LTS（已结束，接入显示**高**）；来源：Debian Wiki `LTS`、`distro-info-data/debian.csv` |
| Debian 12 | 2028-06-30 | 含 Debian LTS；来源：同上 |
| Debian 13 | 2030-06-30 | 含 Debian LTS；来源：同上 |
| Alpine 3.19 | 2025-11-01 | main 仓库支持（已结束）；来源：`alpinelinux.org/releases/` |
| Alpine 3.20 | 2026-04-01 | main 仓库支持（已结束）；来源：同上 |
| Alpine 3.21 | 2026-11-01 | main 仓库支持（已结束）；来源：同上 |
| Alpine 3.22 | 2027-05-01 | main 仓库支持；来源：同上 |
| Alpine 3.23 | 2027-11-01 | main 仓库支持；来源：同上 |

### 2.2 SSH

用 `sshd -T` 读取**实际生效**的配置，不解析配置文件，这样 `Include`、`sshd_config.d/` 和默认值都会算进去。`Match` 块要单独判断：对 root 用 `sshd -T -C user=root,host=,addr=` 再取一次结果。

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `ssh.empty_password` | 允许空密码登录 | `permitemptypasswords yes` | **严重** |
| `ssh.root_password` | root 可用密码登录 | `permitrootlogin yes`，并且密码登录或键盘交互认证已开启 | **高** |
| `ssh.password_auth` | 允许密码登录 | `passwordauthentication yes` 或 `kbdinteractiveauthentication yes` | **中**；入侵告警显示近 24 小时有暴力破解时升为**高** |
| `ssh.weak_crypto` | 弱加密算法 | `ciphers`、`kexalgorithms`、`macs` 中包含 CBC 模式、`arcfour`、`diffie-hellman-group1-sha1`、`diffie-hellman-group14-sha1`、`hmac-md5`、`hmac-sha1` | **低** |
| `ssh.max_auth_tries` | 单次连接的尝试次数 | `maxauthtries` 大于 6 | **低** |
| `ssh.keys` | 授权公钥清单 | 见下 | 新增公钥为**高** |

**授权公钥审计**（`ssh.keys`）：读取 root 和所有可登录用户的 `authorized_keys`（包括 `AuthorizedKeysFile` 指定的位置），每个公钥上报用户、类型、SHA256 指纹和截断后的注释。第一次体检时建立基线；之后**出现基线里没有的公钥就判为高**，因为这是常见的后门手法。管理员确认后可以加入基线。不安全的公钥类型（`ssh-dss`、短于 2048 位的 RSA）记为**低**。

### 2.3 账户与权限

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `acct.uid0` | 除 root 外的 UID 0 账户 | 存在 | **严重** |
| `acct.empty_password` | 空密码账户 | `/etc/shadow` 中密码字段为空的账户 | **严重** |
| `acct.new_login_user` | 新增的可登录账户 | 登录 shell 不是 `nologin` / `false`、且不在基线里的账户 | **中** |
| `acct.sudo_nopasswd` | 免密 sudo | sudoers（含 `sudoers.d`）里有 `NOPASSWD` 规则 | **提示**，只列出不扣分 |

### 2.4 暴露面

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `net.firewall` | 防火墙状态 | 面板管理 UFW 的服务器上 UFW 未启用，或默认入站策略不是 deny | **高** |
| `net.risky_service` | 公网可访问的高危服务 | 下列端口监听在非回环地址，并且防火墙允许任意来源访问：MySQL 3306、PostgreSQL 5432、Redis 6379、MongoDB 27017、Elasticsearch 9200、Memcached 11211、Docker API 2375 / 2376、etcd 2379、Kubelet 10250 | **高**（Docker API 2375 为**严重**） |
| `net.docker_bypass` | Docker 绕过 UFW | 安装了 Docker，并且有容器非回环发布端口在 `nat` 表 `DOCKER` 链写入 `DNAT` 且 `DOCKER-USER` 链无自定义限制规则，导致流量直接走 `FORWARD` 链绕过 UFW | **中**（仅存在 `DOCKER-USER` 自定义规则或采集不完整无法确认时降为**提示**） |

**Docker 发布端口暴露判定规则**（`net.risky_service`、`net.docker_bypass`、`image.vuln`、`app.patch_behind`、`app.eol` 统一复用 `dockerPublishedPortPath`）：

- Agent（`0.6.39+` / `0.6.40+`）在只读 `health.scan` 中额外采集 `dockerd` 启动参数（仅解析 `--iptables`、`--ip6tables`、`--userland-proxy`、`--firewall-backend`、`--config-file`）、`daemon.json`（仅解析上述四键）以及只读 `iptables-save` / `ip6tables-save` 的版本后端标识（`--version` 中的 `nf_tables` / `legacy`）、`legacy tables present` 警告注释行、`nat` 表 `DOCKER` 链 `DNAT` 与 `filter` 表 `DOCKER-USER` 链规则；绝不运行 `iptables-legacy-save` 或 `nft` 命令。
- 对每个非回环已发布端口按地址族（`0.0.0.0` 为 IPv4、`[::]` 为 IPv6）分别判定（配置优先级：启动参数 > `daemon.json` > 默认 `true`，IPv6 同时要求 `ip6tables` 生效）：
  1. **旧 Agent**（未上报 `Firewall` 事实）：维持原判定（视为绕过 UFW），并在 `Actual` 末尾提示升级 Agent 到 `0.6.39` 后可确认是否真的绕过 UFW。
  2. **防火墙后端与 legacy 警告识别**（当有效 `iptables` 为开启时）：
     - 若有效 `firewall-backend` 为 `nftables`，直接判为无法确认（`BackendUncertain`：面板暂不解析 nft 规则）；
     - 若该地址族的 `iptables-save` / `ip6tables-save` 输出包含 `legacy tables present` 警告注释行，无论当前后端中是否找到 `DNAT`，均判为无法确认（`BackendUncertain`：Docker 规则或 `DOCKER-USER` 可能位于另一套后端中）。
     - 若有效 `iptables` 为 `false`，后端与 legacy 警告无关，直接继续按第 4 步核查。
  3. **存在匹配 `DNAT`**：若 `DOCKER-USER` 为空或仅有一条无条件 `RETURN`，判为绕过 UFW（暴露）；若 `DOCKER-USER` 存在其他自定义规则（如 `ufw-docker` 或手工限制规则）或 `nat`/`filter` 采集失败/截断，判为无法确认（`net.docker_bypass` 降为**提示**，`net.risky_service` 归入覆盖限制而不判**高**，`image.vuln`/`app.patch_behind`/`app.eol` 保守按对外开放处理且不提示「绕过 UFW」）。
  4. **未找到匹配 `DNAT`**：
     - 若有效配置开启该地址族的 `iptables`（`configIPTables=true`），但 `iptables-save` 中未见该端口的 `DNAT`：不再误判为安全，直接判为无法确认（`BackendUncertain`：可能是 `iptables-legacy` / `iptables-nft` 后端不一致或 Docker 使用其他防火墙后端），并给出 `iptables-save --version`、`iptables-legacy-save`、`nft list ruleset` 核查命令；该兜底规则同样覆盖未上报后端字段的 `0.6.39` Agent。
     - 仅当有效 `iptables` 为 `false` 且 `nat` 表完整确认无 `DNAT` 时，才进入宿主机路径：若 `userland-proxy` 已关闭且 `HealthExposureFacts.Listeners` 中确无该端口非回环监听，判为未监听（不开放）；否则端口经 `docker-proxy` 在宿主机 `INPUT` 链监听并受 UFW 约束，直接复用 `analyzeHostListenerPublicReach` 按 UFW 规则判定放行、拒绝或不确定，且不再计入 `net.docker_bypass`（在 `Actual` 中补充统计说明）。
- **双栈合并、已知限制与云安全组说明**：同一容器、同一服务（宿主机端口、容器端口与协议相同）的 `0.0.0.0` 与 `[::]` 绑定合并为一项展示（如 `0.0.0.0 / [::]:3306/tcp`），地址族结论不同时取更严重者并分别说明原因。**已知限制**：Agent 不解析 `nft` 规则，也不会读取另一套 `iptables` 后端（如 `iptables-legacy-save`）的规则；遇到上述后端差异时统一降为无法确认，由管理员人工核对后决定是否修复或忽略。**云安全组在机器外部，无法检测；如果由安全组拦截，请用「忽略」并写明原因。**

可疑监听端口已由入侵告警负责，这里不重复检查；体检报告里只附一个链接，跳到入侵告警标签页。

### 2.5 系统基础

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `sys.time_sync` | 时间同步 | `timedatectl` 显示未同步；或 Alpine 上没有运行 chronyd / ntpd | **低**（时间不准会影响 TLS 证书校验和后台 TOTP 登录） |
| `sys.agent_version` | Agent 版本 | 落后面板当前发布版本两个以上 | **低**，附「升级 Agent」按钮 |

### 2.6 应用与容器

系统包里的软件（用 apt / apk 装的 nginx、PostgreSQL 等）已经由 2.1 的安全更新检查覆盖，这里只管**不经过发行版包管理**的软件：面板自己管理的组件、Docker 容器，以及手动安装的程序。

先生成一份**软件清单**，再按清单逐项判断。清单在报告里单独展示，即使全部通过也能看到每台机器上跑了什么、什么版本。

| 来源 | 怎么采集 | 能拿到什么 |
| --- | --- | --- |
| 面板管理的组件 | Agent 已上报的 `coreVersion` / `coreBuild`、Agent 版本 | sing-box、mui-agent、mui-forward 的版本 |
| Docker | helper 通过 Docker socket 只调用读接口（`GET /version`、`/containers/json`、`/containers/{id}/json`、`/images/{id}/json`），不依赖 docker 命令 | Docker Engine 版本；每个运行中容器的镜像名、标签、镜像摘要（digest）、镜像创建时间、发布的端口、是否特权、挂载、网络模式；镜像环境变量里的版本号 |
| 手动安装的程序 | 对每个非回环的监听端口，找到进程的可执行文件，用 `dpkg -S` / `apk info --who-owns` 判断是否属于某个系统包 | 不属于任何包的监听程序的路径（版本只在能识别时上报） |

**容器里软件的版本**：官方镜像会在环境变量里写明版本，例如 `PG_VERSION`、`NGINX_VERSION`、`REDIS_VERSION`、`MYSQL_VERSION`、`MARIADB_VERSION`。优先用这些变量，其次用镜像标签。镜像用 `latest` 标签且没有版本变量时，版本记为未知。

#### 检查项

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `app.singbox` | sing-box 版本 | 低于面板当前固定的版本（sing-box 安全公告以后再做） | 过旧为**低** |
| `app.eol` | 停止维护的软件版本 | 容器或手动安装的 PostgreSQL、MySQL、MariaDB、Redis、nginx、Docker Engine 的大版本已过支持期 | 对公网开放的服务为**高**，其余为**中** |
| `app.redis_noauth` | Redis 无密码 | 本机能连上 Redis 端口，未认证发送 `PING` 就能收到 `PONG` | 只监听回环地址为**中**，对外监听为**严重** |
| `docker.privileged` | 特权容器 | 容器以 `--privileged` 运行，或挂载了 `/var/run/docker.sock` | **中**（容器被攻破就等于整机被攻破） |
| `docker.host_root` | 挂载宿主机敏感目录 | 挂载了 `/`、`/etc`、`/root` 且可写 | **中** |
| `docker.stale_image` | 镜像长期未更新 | 镜像创建时间超过 180 天 | **低**（旧镜像里的系统库通常有已修复的漏洞） |
| `docker.latest_tag` | 使用 `latest` 标签 | 镜像标签为 `latest` 或没写标签 | **提示**（无法确定版本，也无法判断是否过旧） |
| `app.unmanaged` | 来历不明的监听程序 | 非回环监听端口的进程不属于任何系统包，也不在容器里，也不是面板管理的组件 | **提示**，列出路径供核对；新出现的由入侵告警的可疑端口负责 |

**版本数据从哪来**：各软件的最新版本和大版本支持期来自 2.7 节的版本数据源；sing-box 安全公告以后再做。

### 2.7 软件版本一览

除了判断有没有问题，还要能直接看到**每台服务器上的重要软件分别是什么版本、能不能升级、最新是多少**。

#### 收录哪些软件

- **固定关注清单**（装了就列出）：内核、OpenSSH、OpenSSL、glibc、sudo、systemd、Docker Engine、containerd、nginx、Apache、Caddy、HAProxy、PostgreSQL、MySQL、MariaDB、Redis、MongoDB、sing-box、mui-agent。
- **对外监听的程序**：不在清单里、但监听了非回环端口的程序也列出来，能识别出版本的就显示版本。
- 不列出全部系统包（一台机器常有上千个），完整的可升级包数量只在 `patch.security` 里显示。

#### 每个软件显示什么

| 字段 | 说明 | 系统包 | 容器 / 上游程序 |
| --- | --- | --- | --- |
| 当前版本 | 实际安装或运行的版本 | `dpkg-query` / `apk info` 的完整版本，例如 `1:9.6p1-3ubuntu13.5` | 版本变量、镜像标签或程序自报的版本，例如 `16.4` |
| 可升级到 | **同一来源里**能直接升级到的版本 | 软件源里的候选版本（来自模拟升级），并标出是否是安全更新 | 同一大版本里的最新小版本，例如 `16.4 → 16.8` |
| 上游最新 | 上游项目的最新版本 | **仅作参考，不参与判断**（发行版有回移补丁） | 参与判断 |
| 支持状态 | 这个大版本是否还在维护 | 跟随系统支持期（2.1 节） | 维护中 / 即将停止（不足 90 天）/ 已停止 |
| 来源 | 系统包 / 第三方软件源 / 容器 / 面板组件 / 手动安装 | | |

第三方软件源（例如 nginx.org、PGDG、Docker 官方源）装的包仍然是系统包，「可升级到」照样来自模拟升级；但第三方源没有单独的安全通道，所以有新版本时一律标「有更新」，不标「安全更新」。

#### 版本数据源（面板侧）

- 上游最新版本和大版本支持期由面板在**下发体检任务时在后台预取**（从 [endoflife.date](https://endoflife.date) 公开 API 拉取），结果缓存 24 小时，判定时只读缓存不联网；没人体检就不拉取。它覆盖上面清单里的大部分软件，也包括 Ubuntu、Debian、Alpine 的支持期，替代 2.1 节手写的支持期表（查不到时回退到手写表），避免手写日期出错。
- 请求只带软件名，不带任何服务器信息。
- 拉取失败时用上次缓存；从没拉取成功过时用面板内置的一份初始数据，并在界面上标明「版本数据可能过期」。
- 设置里可以关闭在线拉取，只用内置数据。
- sing-box 不在 endoflife.date 里，用 GitHub Releases 的最新版本作参考；面板升级 sing-box 仍以「面板固定的版本」为准，不会因为上游出了新版本就提示必须升级。

#### 相关检查项

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `app.patch_behind` | 小版本落后 | 容器或手动安装的软件，同一大版本内已有更新的小版本 | 对公网开放的为**中**，其余为**低** |
| `pkg.update_available` | 系统包有非安全更新 | 关注清单里的系统包有候选版本，但不是安全更新 | **提示** |

已停止维护的版本由 `app.eol`（2.6 节）和 `patch.eol`（2.1 节）负责，这里不重复判断。

#### 镜像漏洞扫描（阶段 E）

上面的检查只能看出「版本旧」「停止维护」，看不出镜像里具体有哪些已知漏洞。要做到这一点，需要扫描镜像内的软件包。扫描**在面板主机上进行，不在服务器上进行**。

**部署**

- 在 `deploy/compose.yaml` 中新增 `mui-trivy` 容器（`profiles: [trivy]`，未启用部署完全不受影响），以 Trivy 服务端模式运行：`trivy server --listen 0.0.0.0:4954 --token-header X-Mui-Trivy-Token`。镜像同时固定非 `latest` 版本号与 `sha256` 摘要。
- **网络隔离与 Token 鉴权**：新建独立非外部 bridge 网络 `mui-trivy`，仅 `mui-service` 和 `mui-trivy` 接入；`mui-trivy` 不挂 `docker_default`、不映射任何宿主机端口（网络不设 `internal: true` 以便下载漏洞库）。两侧通过 `.env` 中的 `MUI_TRIVY_TOKEN` 鉴权（`deploy/publish.sh --init-env` 首次部署时自动生成 32 字节十六进制随机值，不写入日志）。
- 漏洞库放在持久卷 `mui-trivy-cache` 中（当前约 2 GB），由 Trivy 服务端自带后台 worker 定时自动更新（v0.77.0 为每小时检查一次），更新失败时继续沿用旧库。`mui-service` 以只读方式挂载到 `/trivy-cache` 读取 `db/metadata.json` 获取漏洞库更新时间；超过 3 天未更新时界面提示「漏洞库可能已过期」（仅提示，不改判定）。
- `mui-service` 镜像通过 `COPY --from=<同一版本@sha256>` 内置同版本 Trivy 客户端，由 `deploy/publish.sh` 在构建前校验 `compose.yaml` 与 `Mui.Dockerfile` 两处镜像引用一致。新增临时扫描卷 `mui-trivy-tmp` 挂载到 `/app/scan-tmp`，并将 `mui-service` 内存上限从 512M 提升至 1G；`compose.backend.yaml` 同样支持启用 `trivy` profile。
- `deploy/publish.sh` 新增 `--service trivy`（仅拉取并启动 `mui-trivy`，默认 15 分钟健康检查等待上限）与 `WITH_TRIVY=1` / `--with-trivy`（仅随 `--service all` 生效）；`--service frontend` 和 `--service backend` 永不触碰 `mui-trivy`。未配置 `MUI_TRIVY_URL` 或设置页关闭「镜像漏洞扫描」开关时，相关检查项判为 `na`，不入队也不调用 Trivy。

**扫描流程与安全校验**

1. 体检上报的容器信息里包含镜像名、镜像摘要（`RepoDigests`）和平台（`ImageOS/ImageArch[/ImageVariant]`，`ImageOS` 为空时默认 `linux`）。面板从 `RepoDigests` 中匹配与 `Image` 同仓库的一条，得到规范化的 `仓库@sha256:摘要`。
2. **仓库白名单（防 SSRF）**：镜像引用来自 Agent，面板先严格解析并规范化，再校验仓库主机。仅允许 `docker.io`（含 `index.docker.io` / `registry-1.docker.io`）、`ghcr.io`、`quay.io`、`gcr.io`、`registry.k8s.io`、`public.ecr.aws`、`mcr.microsoft.com`、`lscr.io`；一律拒绝 IP 字面量、`localhost`、单段主机名、带端口主机、白名单外域名、以 `-` 开头的引用、非 `sha256` / 长度异常摘要以及 tag 与摘要混写的异常格式。
3. **安全执行约束**：通过 `exec.CommandContext` 传参数数组调用 Trivy（绝不经 shell），固定使用 `--image-src remote`（不碰本地容器运行时）、`--scanners vuln`（关闭 secret 扫描，避免将镜像内密钥写入面板库）、跳过 JAR/Java DB（结果标注「Java 依赖未扫描」）。子进程仅传入最小环境变量集（`PATH`、`HOME`、`TMPDIR`、`TRIVY_TOKEN`、`GOMEMLIMIT=384MiB`），不继承 `MUI_*`；Docker Hub 凭据仅在目标仓库为 `docker.io` 时通过 `TRIVY_USERNAME` / `TRIVY_PASSWORD` 注入。扫描前校验 `/app/scan-tmp` 可用空间 ≥ 2 GB，结果文件 > 64 MB 拒绝解析，超时 10 分钟强杀整个进程组并清理临时目录。
4. **队列、缓存与结果回写**：体检判定完成后（释放服务器锁后），按 `（摘要, 平台）` 入队 `mui_image_scans`：24 小时内有 `done` 结果直接命中缓存；已在 `queued` / `running` 不重复入队；上次 `failed` 在 1 小时内退避不重扫。全局并发上限 2（PostgreSQL advisory lock + 条件 UPDATE，SQLite 进程内锁），`running` 超过 15 分钟自动回收为 `failed`（「扫描超时或中断」），重启时将遗留 `running` 重置为 `queued`。扫描刚入队时 `image.vuln` 暂判 `unknown`（「镜像漏洞扫描中」），且不计入「超过三分之一未知 → 检查不完整」规则；扫描完成后，面板找出所有最新报告属于当前接入代际（`EnrollGeneration`）且包含该 `（摘要, 平台）` 的服务器，逐台加锁重新判定并事务回写 `mui_health_results`，同时自然推进 `reportVersion`（旧确认窗口收到 409）。

**支持范围**

- 支持上述白名单内的公开仓库镜像；本地构建无 `RepoDigests`、摘要/平台异常或非白名单仓库记为 `unsupported` 并展示具体原因，不入队。
- Docker Hub 对匿名拉取有频率限制。去重、24 小时缓存与 1 小时失败退避可大幅减少拉取次数；设置页可选填 Docker Hub 账号（建议使用只读访问令牌 Read-only Access Token），使用 `Store.Encrypt` 加密保存，GET 不回显密码，支持清除且全程记入审计日志（不含密码）。

**结果展示与修复建议**

- 「镜像漏洞」小节按容器展示镜像名、平台、扫描状态与统计，例如「postgres:15.3 · 有修复版本：严重 0 · 高危 3」；存在扫描中镜像时前端每 10 秒自动轮询刷新，扫完或离开页面停止。
- 展开后以响应式卡片表格展示有修复版本（`FixedVersion` 非空或 `Status == fixed`，按 `（漏洞 ID, 软件包, 当前版本）` 去重，最多保留 200 条并标注截断）的严重 / 高危明细：漏洞 ID、软件包、当前版本、修复版本。漏洞 ID 链接由前端严格按 `CVE-YYYY-N`（NVD）与 `GHSA-xxxx-xxxx-xxxx`（GitHub Advisories）格式自行拼接并附加 `rel="noopener noreferrer"`，不使用 Trivy 输出 URL。
- 无修复版本的严重 / 高危只展示数量并默认折叠；中、低危只展示数量；页内同时展示漏洞库更新时间、是否过期及「Java 依赖未扫描」标注。
- **修复建议**：不编造「升级到某个镜像版本即可修复」。若 B2-2 版本数据包含该软件同一大版本的最新小版本，提示「上游最新小版本为 X，升级镜像后请重新体检确认漏洞是否已修复」；否则提示「拉取该镜像的最新版本（`docker compose pull && docker compose up -d`），然后重新体检确认」。

**检查项**

| ID | 检查 | 未通过的条件 | 等级 |
| --- | --- | --- | --- |
| `image.vuln` | 镜像漏洞 | 有**有修复版本的**严重漏洞 | 容器对公网开放为**高**，其余为**中** |
| `image.vuln` | 镜像漏洞 | 只有有修复版本的高危漏洞 | **中** |
| `image.scan_failed` | 镜像未能扫描 | 扫描失败或不支持扫描 | **提示** |

只有「有修复版本」的漏洞计入等级，避免一堆暂时无法处理的漏洞让整机长期显示「需处理」。

**已知限制**

- **外部层地址（foreign layer）风险**：OCI/Docker 镜像清单里的 foreign layer 可以携带外部 `urls`。当镜像仓库缺少对应 blob 时，Trivy 底层使用的 `go-containerregistry` 可能转而请求这些外部 URL。攻击者理论上可以构造一个托管在白名单公开仓库上的特制镜像，借被入侵的 Agent 上报给面板，从而诱使面板发起盲 GET 请求（但攻击者无法看到响应内容）。本期接受该风险，理由：面板已对镜像仓库实施严格白名单限制，且 Docker Hub 凭据仅会发送给 registry 主机本身，不会随 foreign layer 发往外部地址。若后续需要进一步收紧，可在调用 Trivy 之前由面板先拉取 manifest 并拒绝包含 `urls` 字段的层；代价是每个镜像多消耗一次 manifest 请求，会占用 Docker Hub 的拉取配额。
- **容器对外开放判定（发布端口与宿主机网络）**：`image.vuln`、`app.patch_behind` 与 `app.eol` 统一通过 `evaluateContainerExposure` / `containerPubliclyExposed` 判定容器是否对公网开放。对于已发布非回环端口，统一复用 `dockerPublishedPortPath`（见 2.4 节）：仅在确认存在 `DNAT` 且 `DOCKER-USER` 无自定义规则（或旧 Agent 回退）时标注「绕过 UFW」；经 `docker-proxy` 受 UFW 约束且已被 UFW 拒绝、或已关闭 `iptables` 与 `userland-proxy` 且宿主机无监听时判为不开放并在 `Actual` 中写明原因；`DOCKER-USER` 存在自定义规则或采集不确定时保守判为对外开放。对 `network_mode: host` 容器会先核对 Agent 采集的非回环监听归属（`HealthExposureFacts.Listeners` 与 `HealthAppsFacts.Listeners` 中的 `Owner == "container"`），再复用 `net.risky_service` 的 `analyzeHostListenerPublicReach` 结合 UFW 状态与规则判断候选监听是否允许任意来源访问：任一候选监听被 UFW（或自动防火墙模式下未启用的 UFW）放行时判为对外开放；监听采集失败/被截断、UFW 状态读取失败、手动防火墙模式下未启用 UFW、默认入站策略未解析，或 UFW 规则截断/含未解析规则/含未知应用规则导致无法确认时，均保守判为对外开放并在 `Actual` 中注明原因；全部候选监听均被 UFW 明确拒绝时判为不开放，并在 `Actual` 中注明「宿主机网络容器的非回环监听均被 UFW 拒绝」（不误套「Docker 发布端口绕过 UFW」的提示）。因现有 Agent 仅记录进程归属为容器、不携带具体容器 ID，同一宿主机上存在多个 `network_mode: host` 容器时仍按保守策略统一归类。云安全组在机器外部，无法检测；如果由安全组拦截，请用「忽略」并写明原因。
- **网段固定与出网 NAT**：`deploy/compose.yaml` 为隔离网桥 `mui-trivy` 固定了子网 `${MUI_TRIVY_SUBNET:-172.19.0.0/16}`（需避免与宿主机已有网段或 `docker_default` 冲突）。若宿主机 `/etc/docker/daemon.json` 配置了 `"iptables": false`，需由管理员自行在 `/etc/ufw/before.rules` 的 `*nat` 段为该网段添加出网 `MASQUERADE` 规则，否则 `mui-trivy` 将无法联网更新漏洞库；`deploy/publish.sh` 在部署 `mui-trivy` 后会执行非阻塞的出网自检并给出告警。
- **过期重扫期间沿用旧结果与未入队状态**：超过 24 小时缓存的 `done` 记录重新入队时，会将上一次的扫描结果与完成时间快照到 `prev_*` 列；只要旧结果在 7 天以内，重扫期间继续沿用旧结果参与判定与展示（不闪烁为「扫描中」/ `unknown`，并标注「正在重新扫描（显示 `<时间>` 的结果）」），超过 7 天则照常显示「扫描中」；新扫描完成（`done` 或 `failed`）后统一清空 `prev_*` 列（失败时如实展示失败，不再回退旧结果）。非入队主流程中若数据库无记录，统一展示为 `notQueued`（「尚未加入扫描队列，下次体检时扫描」），不触发前端轮询且 `image.vuln` 返回 `unknown`（「部分镜像尚未扫描」，计入三分之一「检查不完整」规则）；前端对同一份报告的连续 10 秒轮询上限为 20 分钟，超时后停止自动刷新并提示手动刷新。

---

## 3. 等级与展示规则

- **整机等级**取未通过项中最高的那一级，忽略「已忽略 / 未知 / 不适用」：有严重 → **危险**（红）；有高 → **需处理**（橙）；有中 → **注意**（黄）；其余 → **良好**（绿）。低和提示不影响等级。
- 同时显示各等级的未通过数量，例如「需处理 · 高 2 · 中 1」。不做 0–100 的分数，分数会让人纠结 87 分和 91 分的区别，等级更直观。
- **未知过多时不显示良好**：超过三分之一的项目是未知时，显示「检查不完整」（灰），并说明原因。
- **忽略**：每台服务器的每个检查项都可以「忽略」，需要填写原因，可选到期时间（默认 90 天）。忽略的项目不计入等级，在报告中折叠显示；到期后自动恢复检查。`ssh.keys` 和 `acct.new_login_user` 不用「忽略」，而是用「加入基线」。

---

## 4. 数据流

```mermaid
sequenceDiagram
    participant H as helper（root，只读）
    participant A as Agent
    participant P as 面板
    participant U as 管理员
    U->>P: 点击「立即体检」（单台或批量）
    P->>A: 下发 health.scan 任务（现有 Operation 通道）
    A->>H: health.scan
    H-->>A: 原始事实（配置值、包列表、公钥指纹…）
    A->>P: POST /agent/health（任务 ID + 事实 + 采集错误）
    P->>P: 按规则判定、套用忽略和基线、计算等级
    P-->>U: 任务完成，界面刷新报告
```

Agent **不会自行定时体检**，只在收到任务时执行一次。

**判定放在面板里，Agent 只采集事实**。这样调整规则、阈值、支持期表或关键包清单时只需要更新面板，不用给每台服务器升级 Agent。Agent 只负责「读到了什么」，例如 `permitrootlogin=prohibit-password`、`securityUpdates=[{name, from, to, origin}]`。

### 4.1 Agent / helper

- helper 新增只读操作 `health.scan`：不占写锁，和 `ids.poll` 同一类。
- 所有命令都用固定参数直接执行，不经过 shell；单条命令超时 20 秒（其中 `apt-get update` 单条放宽到 90 秒），整次体检总限时 3 分钟（小于 helper 的 4 分钟超时和面板 5 分钟重新认领窗口）；用 `nice` / `ionice` 降低优先级。
- Debian / Ubuntu 刷新独立索引目录时通过环境变量 `APT_CONFIG` 指向 helper 状态目录下的私有配置文件，将其 `Dir::Etc::main` 指向另一份私有配置文件（复制既有 `/etc/apt/apt.conf` 内容后追加 `#clear APT::Update::Pre-Invoke;`、`#clear APT::Update::Post-Invoke;`、`#clear APT::Update::Post-Invoke-Success;`），从而只清空更新钩子（避免触发 Ubuntu `command-not-found` / ESM 写系统文件），同时保留 `/etc/apt/apt.conf.d` 中的代理等设置。
- 刷新软件源是唯一需要联网的步骤，只在体检时进行：上次刷新超过 24 小时才刷新。失败时继续用上次的索引，并把 `patch.index` 标为过期（从未成功刷新时 `patch.security` 记为「未知」）。
- 上次刷新软件源的时间存在 helper 的状态目录（`/var/lib/mui-agent-helper/health`）里，Agent 重启或升级后不会丢失。公钥和账户的基线不放在服务器上，由面板的 `mui_health_baselines` 与 `mui_health_baseline_state` 保存：某类数据第一次采集成功时（即使为空）面板即写入 `mui_health_baseline_state` 建立基线，之后的体检与基线对比。这样基线不会被服务器上的入侵者篡改，也不会因首次 0 公钥导致漏报。
- 上报体积上限 256 KB。包列表超过 500 个时只报数量和关键包。
- 兼容旧 Agent：面板按 Agent 版本判断是否支持体检，不支持时「立即体检」按钮不可用，并提示「需要升级 Agent」；对于缺少补丁或公钥字段的上报，面板将对应检查项判为「不适用」而非「未知」。新 Agent 配旧面板时不会收到任务，不需要额外处理。
- `managementMode=offline` 的服务器没有在线 Agent，显示「离线管理，不支持体检」。

### 4.2 面板

- 新表（SQLite 和 PostgreSQL 都要支持，走 `store_migrate.go` 追加迁移）：

| 表 | 关键字段 | 说明 |
| --- | --- | --- |
| `mui_health_reports` | server_id、scanned_at、agent_version、facts（JSON）、errors（JSON） | 每台服务器只保留最近一份原始事实 |
| `mui_health_results` | server_id、check_id、status、severity、detail（JSON）、first_failed_at | 判定结果；`first_failed_at` 记录第一次在体检中发现该问题的时间 |
| `mui_health_ignores` | server_id、check_id、reason、until、created_by | 忽略规则 |
| `mui_health_baselines` | server_id、kind（ssh_key / login_user）、value、accepted_at | 公钥指纹、可登录账户的基线 |
| `mui_health_baseline_state` | server_id、kind、initialized_at | 记录每台服务器各类基线是否已完成首次建立（即使首次为空），避免首次 0 公钥时后续植入公钥被误当成首次建立基线 |

- 接口：
  - `GET /api/health`：所有服务器的等级和各等级数量，给服务器列表和首页用。
  - `GET /api/servers/{id}/health`：单台服务器的完整报告。
  - `POST /api/servers/{id}/health/scan`：立即体检，走现有的 Operation 任务通道下发。
  - `POST /api/health/scan`：批量体检，参数为服务器 ID 列表；同时最多下发 5 台，其余排队，避免多台同时刷新软件源。
  - 同一台服务器已有体检任务在进行时，重复点击直接返回进行中的任务。
  - `POST` / `DELETE /api/servers/{id}/health/ignores`：添加或取消忽略。
  - `POST /api/servers/{id}/health/baseline`：把公钥或账户加入基线。
- 每次判定结果变化都写一条审计日志。

---

## 5. 界面

### 5.1 服务器列表

新增「体检」列：显示一个等级徽章（危险 / 需处理 / 注意 / 良好 / 检查不完整 / 未体检 / 不支持），悬停显示各等级数量和体检时间，点击打开「主机安全」弹窗的「安全体检」标签页。筛选里增加按体检等级筛选。

- 报告超过 7 天时，徽章旁显示「7 天前」，提醒结果可能已经过时。
- 批量操作里增加「体检选中的服务器」，显示进度（例如「体检中 3 / 11」）。

### 5.2 「主机安全」弹窗：新增「安全体检」标签页

```text
主机安全 · mmcat-jp-1
[ 入侵告警 ] [ 安全体检 ]

需处理 · 高 2 · 中 1 · 低 1      上次体检 2 小时前  [ 立即体检 ]

▼ 补丁与漏洞
  ✕ 高  12 个安全更新待安装（含 openssh-server、linux-image）
        原因：已公开的漏洞可能被利用。
        修复：sudo apt-get update && sudo apt-get upgrade        [复制] [忽略]
  ✕ 中  已安装新内核，19 天未重启                                 [忽略]
▼ SSH
  ✕ 高  发现 1 个基线外的授权公钥：root · ssh-ed25519 SHA256:Xq… "laptop"
        如果不是你添加的，说明服务器可能已被入侵。          [加入基线]
  ✓     不允许空密码登录
  ✓     root 不能用密码登录
▶ 已通过 14 项 · 已忽略 1 项 · 未知 0 项（折叠）
```

- 只展开有问题的项目，已通过、已忽略和未知的项目默认折叠。
- 每个未通过项包含：等级、一句话结论、实际读到的值、为什么危险、修复命令。修复命令按系统区分：Debian / Ubuntu 和 Alpine 给出不同的命令。
- SSH 相关的修复命令旁边要提示：**修改前先保持当前会话不断开，另开一个窗口确认能登录**，避免把自己锁在外面。

### 5.3 首页

本期不改首页。

### 5.4 软件版本

**单台服务器**：「安全体检」标签页里加一个「软件版本」分区，表格展示 2.7 节的字段：

```text
软件        来源          当前版本               可升级到                 上游最新   支持状态
OpenSSH     系统包        1:9.6p1-3ubuntu13.5    1:9.6p1-3ubuntu13.8 安全   10.2       维护中
PostgreSQL  容器 db       16.4                   16.8                     18.1       维护中
Redis       容器 cache    6.2.14                 6.2.20                   8.2        已停止
sing-box    面板组件      1.12.4                 1.12.9（面板固定）        1.13.0     —
```

**所有服务器**：服务器页增加「软件版本」视图，按软件汇总各服务器上的版本分布，方便找出落后的机器：

```text
OpenSSH     1:9.6p1-3ubuntu13.8 × 8 台    1:8.9p1-3ubuntu0.10 × 3 台（有安全更新）
sing-box    1.12.9 × 10 台                1.12.4 × 1 台
```

点击某个版本可以看到是哪几台服务器。

### 5.5 设置

「安全体检」设置区：

- 体检时刷新软件源：**默认开启**（已确认）。关闭后 `patch.security` 只基于系统现有的索引，`patch.index` 会提示结果可能过期。
- 高危服务端口清单：可增删。

---

## 6. 定时体检与通知（本期不做）

**本期不做。** 体检结果只在面板里查看，不推送 Telegram，首页也不提示。

以后要做定时体检时再考虑以下几点（这里只记录，不在本期实现）：

- 定时体检：在设置里选择间隔（例如 6 / 12 / 24 小时），由面板按间隔下发任务，仍然复用本期的 `health.scan`，Agent 不需要再改。
- 通知：Telegram 单独开关；只推送新出现的严重和高级别问题，同一问题解决前不重复推送；多台服务器的同一问题合并成一条。
- 「授权公钥变化」「新增 UID 0 账户」属于入侵迹象，以后可以考虑并入入侵告警，实时推送。

---

## 7. 安全考虑

- `health.scan` 是只读操作，参数固定，面板无法通过它在服务器上执行任意命令。
- 解析命令输出时，用户名、公钥注释等内容可能被攻击者控制，要截断长度、去掉控制字符后才能入库和展示（同入侵告警的日志解析要求）。
- 访问 Docker socket 时只允许 `GET` 请求，并且只调用 2.6 节列出的几个接口；不调用 `exec`、`logs` 等接口，不读取容器的环境变量值（环境变量里常有数据库密码），只取 2.6 节列出的版本变量名对应的值。
- 体检报告本身就是一份攻击指南（哪台机器有什么漏洞），所以接口只对已登录的管理员开放，状态页（`status-web`）不显示任何体检信息。

---

## 8. 不做的事

- 不做漏洞扫描器式的端口探测或从外部扫描服务器。
- 不按上游版本号给**发行版的包**匹配 CVE 库（原因见第 1 节第 4 条）。
- 不在服务器上运行镜像漏洞扫描，统一在面板主机上做（2.7 节「镜像漏洞扫描」）。
- 不检查 Web 应用本身的漏洞和数据库内部配置（Redis 无密码除外）。
- 不做内核加固 sysctl 清单这类通用基线检查，这类检查结果太多，但多数服务器上并不需要改。
- 第一到第三阶段不做任何自动修复。

---

## 9. 分阶段实现

| 阶段 | 内容 | 是否升级 Agent |
| --- | --- | --- |
| A | 采集与展示：helper `health.scan`、`/agent/health`、面板判定和存储、弹窗标签页、服务器列表徽章。检查项先做 SSH（`ssh.keys` 除外）、账户、暴露面、系统基础 | 是 |
| B | 补丁与漏洞：独立索引刷新、安全更新、需重启、支持期表、自动更新；`ssh.keys` 公钥基线 | 是 |
| B2-1 | 应用与容器（采集与本地规则）：Agent 采集关注清单系统包（含截断前候选版本与第三方源标记）、`mui-forward` 版本、只读 Docker Unix socket 接口（4 条白名单 GET 路径、严格限制 9 个版本环境变量）、非回环监听程序归属（`dpkg -S` / `apk info --who-owns` + cgroup + 面板组件，绝不执行目标程序）、Redis 无密码 `PING` 探测；面板规则 `app.singbox`、`app.redis_noauth`、`docker.privileged`、`docker.host_root`、`docker.stale_image`、`docker.latest_tag`、`app.unmanaged`、`pkg.update_available`；单台服务器的「软件版本」分区 | 是 |
| B2-2 | 应用与容器（在线版本数据与跨机汇总）：`endoflife.date` 与 GitHub Releases（sing-box）在线拉取与 24 小时缓存（下发任务时后台预取、内置离线数据回退、设置开关与手动刷新）、`app.eol` 与 `app.patch_behind` 检查项、`patch.eol` 改用版本数据源、单机「软件版本」补全「上游最新」「支持状态」两列、服务器页的「软件版本」跨机汇总视图（sing-box 安全公告以后再做） | 否（只改面板） |
| C | 忽略、基线确认、批量体检、设置项 | 否（只改面板） |
| D（暂不做） | 一键修复：启用 unattended-upgrades、安装安全更新。SSH 配置的修改必须先用 `sshd -t` 校验，保留当前连接，并在超时未确认时自动回滚 | 是 |
| E（已完成） | 镜像漏洞扫描：独立隔离 `mui-trivy` 容器（固定版本+摘要、独立 bridge 网络与 token 鉴权、漏洞库持久卷）、面板内置同版本 Trivy 客户端与构建前一致性校验、防 SSRF 仓库白名单与子进程环境隔离、扫描队列与「摘要 + 平台」24 小时缓存/1 小时失败退避/15 分钟超时回收、`image.vuln` 与 `image.scan_failed` 规则及按当前接入代际回写存储、前端「镜像漏洞」明细与 10 秒轮询、开关与加密保存的 Docker Hub 只读凭据 | 否（只改面板和部署；依赖 B2 上报的镜像摘要） |

每个阶段的通用要求同 `docs/design/relay-health.md`：SQLite 和 PostgreSQL 都要支持；新代码放新文件；`go build ./...`、`go vet ./...`、`go test ./...`、`web` 下的 `npx tsc --noEmit` 和 `npm run build` 全部通过；Agent 改动的阶段要编译 Linux amd64 / arm64。检查项的判定规则要用 Debian 12、Ubuntu 24.04 和 Alpine 3.22 的真实命令输出写单测。

---

## 10. 已确认

- 体检时允许 Agent 刷新软件源（使用独立索引目录，上次刷新超过 24 小时才刷新）。
- 本期只做手动体检，不做定时检测和通知。
- 面板主机可以访问 endoflife.date 和 GitHub，用于获取软件最新版本和支持期（体检时按需拉取，缓存 24 小时）。
- 一键修复（阶段 D）先不做，体检只给出修复命令，由管理员手动执行。
- 镜像漏洞扫描（阶段 E）要做：在面板主机上部署 `mui-trivy`，允许访问公开镜像仓库。

## 11. 待确认

目前没有待确认的问题。
