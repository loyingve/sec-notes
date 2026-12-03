# DVWA SQL Injection 实战记录（Low 难度）

> 环境：阿里云 ECS 2核2G / Ubuntu 24.04 LTS / Docker 29.10.1 / DVWA 1.10
> 日期：2026-12-03
> 靶场：`http://<公网IP>:8080`（本机 Docker 环境，实验结束后已停止）

---

## 一、环境搭建

1. **云服务器**：阿里云 ECS，华东2（上海），Ubuntu 24.04，2 核 2G，40G ESSD。
2. **系统加固**：配置 UFW（默认拒绝入站，放行 22/8080）、fail2ban 防 SSH 爆破、开启自动安全更新。
3. **Docker**：`docker.io` 直连 Docker Hub 被 DNS 污染（解析到 `31.13.106.4`，i/o timeout），改用国内镜像加速：

```bash
sudo tee /etc/docker/daemon.json > /dev/null <<'EOF'
{
  "registry-mirrors": [
    "https://docker.m.daocloud.io",
    "https://docker.1ms.run",
    "https://docker.xuanyuan.me",
    "https://docker.1panel.live"
  ]
}
EOF
sudo systemctl daemon-reload && sudo systemctl restart docker
```

4. **启动靶场**：

```bash
docker run -d --name dvwa -p 8080:80 vulnerables/web-dvwa
```

5. **端口放行**：系统层 `ufw allow 8080/tcp`，云平台层安全组放行 `8080/8080`——**两层都通才能从公网访问**。

---

## 二、复现过程

### 2.1 正常请求

打开 `/vulnerabilities/sqli/`，输入 `1`，返回 `admin / admin`，说明查询成功。

### 2.2 判断注入点

输入单引号 `'`，页面报 SQL 语法错误 → **存在字符型注入**。

### 2.3 万能密码绕过

输入：

```
' OR 1=1 #
```

返回全部 5 个用户（admin、Gordon Brown、Hack Me、Pablo Picasso、Bob Smith）。

![五个用户全部返回](images/01-sqli-all-users.png)

### 2.4 联合查询

```sql
1' UNION SELECT user(), database() #
```

返回 `root@localhost` / `dvwa`，确认可以**任意读取数据库信息**。

进一步拖取用户表：

```sql
1' UNION SELECT user, password FROM users #
```

拿到 5 个用户的 MD5 哈希。

### 2.5 哈希破解

`admin` 的密码字段：

```
5f4dcc3b5aa765d61d8327deb882cf99
```

丢进 [CrackStation](https://crackstation.net/)，**秒出结果**：

| Hash | Type | Result |
|---|---|---|
| `5f4dcc3b5aa765d61d8327deb882cf99` | md5 | **password** |

![CrackStation 破解结果](images/03-crackstation.png)

这正是 DVWA 默认账号 `admin / password` 的密码。

**为什么这么快？**

CrackStation 用的不是暴力破解，而是 **190GB 的预计算查找表（lookup table）**：提前把所有常见密码算成 MD5 存起来，破解时直接"查表"。

- 因为 MD5 **无盐（unsalted）**：同一个密码永远得到同一个哈希，所以预先算好的表可以复用
- 因为 MD5 **太快**：单张显卡每秒可算几十亿次，把常见密码全算一遍成本极低

**结论：无盐 MD5 = 明文存储。** 拖库之后，攻击者拿到哈希几乎等于拿到密码。

---

## 三、原理分析

### 3.1 漏洞源码（`vulnerabilities/sqli/source/low.php`）

```php
$id = $_REQUEST[ 'id' ];
$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
$result = mysqli_query($GLOBALS["___mysqli_ston"], $query);
```

![low.php 源码](images/02-source-low.png)

**用户输入被直接拼接进 SQL 字符串**，没有做任何过滤或参数化。

### 3.2 拼接后的实际语句

输入 `' OR 1=1 #` 后变成：

```sql
SELECT first_name, last_name FROM users WHERE user_id = '' OR 1=1 #';
```

逐段拆解：

| 片段 | 作用 |
|---|---|
| `''` | 闭合原语句的引号，构造一个空字符串 |
| `OR 1=1` | 恒真条件，使 `WHERE` 对每一行都成立 |
| `#` | MySQL 注释符，注释掉后面残留的 `';`，避免语法错误 |

### 3.3 为什么 UNION 能读任意数据

`UNION` 把两条 SELECT 的结果**纵向合并**，只要列数一致就能拼接：

- 原查询返回 2 列（`first_name, last_name`）
- `SELECT user(), database()` 也是 2 列
- 于是任意函数/表的数据都被塞进了返回结果

**本质：用户输入被当成了 SQL 代码，而不是数据。**

---

## 四、修复方案

### 4.1 使用预编译语句

```php
$stmt = $mysqli->prepare(
    "SELECT first_name, last_name FROM users WHERE user_id = ?"
);
$stmt->bind_param("s", $id);
$stmt->execute();
$result = $stmt->get_result();
```

### 4.2 为什么有效

预编译分两步：

1. **先把 SQL 语句结构发给数据库编译**，此时 `?` 只是一个占位符
2. **再把用户输入作为纯数据绑定进去**

输入的内容**永远不会被解析成 SQL 语法**，所以 `' OR 1=1 #` 只会被当成一个"字符串 ID"去查询，查不到任何东西。

这就是「参数化查询 / 预编译」能从根本上防住 SQL 注入的原因——**不是过滤关键字，而是隔离代码与数据**。

### 4.3 其它辅助措施

- 输入类型校验（ID 应为数字，用 `is_numeric()` 或 `intval()`）
- 最小权限：数据库账号不应有 `DROP`/`FILE` 权限（本例中用的是 `root@localhost`，危险）
- 密码使用 `password_hash()`（bcrypt/argon2），而不是 MD5

### 4.4 密码存储的正确做法

```php
// 存储
$hash = password_hash($password, PASSWORD_DEFAULT);   // bcrypt，自动加盐

// 校验
if (password_verify($input, $storedHash)) { /* 通过 */ }
```

三个要点：

| 要点 | 作用 |
|---|---|
| **加盐**（salt） | 同一密码的哈希也不同，预计算表全部失效 |
| **慢哈希**（bcrypt/argon2） | 单次计算耗时约 100ms，暴力破解成本放大数亿倍 |
| **强密码策略** | 挡住字典攻击，`password` 这种词永远排第一 |

> 记住：**哈希算法本身没被"破解"，被破解的是"无盐 + 快 + 弱密码"这个组合。**

---

## 五、踩坑记录

| 问题 | 原因 | 解决 |
|---|---|---|
| `docker run` 报 `dial tcp 31.13.106.4:443: i/o timeout` | Docker Hub 域名被 DNS 污染 | 配置国内 registry mirror |
| `scp` 报 `Could not resolve hostname g` | 在**服务器**里执行了本地文件的上传命令 | scp 必须在本地 PowerShell 执行 |
| `docker stop dvwa` 报 `cannot connect to the Docker daemon at npipe:////./pipe/dockerDesktopLinuxEngine` | 在**本地 Windows** 执行，且 Docker Desktop 未启动 | 命令要在服务器上执行 |
| SSH 报 `client_loop: ssh_packet_write_poll: Connection aborted` | 空闲连接被 NAT/网络中断 | 配置 `ServerAliveInterval 30` 保活 |
| 安全组加了 8080 还是打不开 | 只改了一层 | ufw 与安全组**两层都要放行** |

---

## 六、收获

1. 完整走通了「云服务器 → 系统加固 → Docker → 靶场 → 漏洞利用」全链路。
2. 理解了 SQL 注入的**成因**（拼接）和**修复**（参数化），而不只是背 payload。
3. 认识到 `#` 与 `-- ` 注释符、UNION 列数匹配这些细节的实际作用。
4. 体会到 MD5 弱哈希在拖库后的实际危害。

---

## 七、下一步

- [ ] DVWA XSS（Reflected / Stored / DOM）
- [ ] Command Injection
- [ ] SQL Injection (Blind) —— 布尔盲注与时间盲注
- [ ] 用 sqlmap 复现同一漏洞，对比手工与工具
- [ ] 学习 `sqlmap` 的 `--dbs --tables --dump` 流程

---

## 八、声明

本实验仅在自己购买的云服务器上进行，用于学习目的。**对未授权的系统进行漏洞测试属于违法行为。**
