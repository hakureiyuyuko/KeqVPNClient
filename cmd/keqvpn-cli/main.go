// Command keqvpn-cli is a diagnostic client for ocserv-go / AnyConnect
// gateways. It is also the reference implementation used by the GUI and
// Android app.
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hakureiyuyuko/keqvpnclient/internal/acproto"
	"github.com/hakureiyuyuko/keqvpnclient/internal/vpn"
)

func main() {
	var (
		server    = flag.String("server", "", "网关地址 host[:port]，例如 vpn.example.com:443")
		user      = flag.String("user", "", "用户名")
		pass      = flag.String("pass", "", "密码（也可用 -pass-stdin）")
		passStdin = flag.Bool("pass-stdin", false, "从标准输入读取密码")
		insecure  = flag.Bool("insecure", false, "接受任意服务器证书（自签环境）")
		caFile    = flag.String("ca", "", "额外信任的 CA 证书（PEM）")
		pin       = flag.String("pin", "", "固定服务器证书 SHA-256 指纹（十六进制）")
		mobile    = flag.Bool("mobile", false, "以移动端身份登录（服务端移动 DPD 策略）")
		useDTLS   = flag.Bool("dtls", true, "启用 DTLS 数据通道")
		simulate  = flag.Bool("simulate", false, "不创建 TUN，用内置模拟网卡验证端到端转发")
		get       = flag.String("get", "", "模拟模式下请求 host:port（直接发 HTTP GET /）")
		dnsName   = flag.String("dns", "", "模拟模式下通过隧道解析该域名（UDP 53）")
		wait      = flag.Duration("wait", 10*time.Second, "保持隧道的时间")
		verbose   = flag.Bool("v", true, "输出过程日志")
	)
	flag.Parse()

	if *server == "" || *user == "" {
		flag.Usage()
		os.Exit(2)
	}
	if *passStdin {
		b, _ := io.ReadAll(os.Stdin)
		*pass = strings.TrimRight(string(b), "\r\n")
	}

	logf := func(string, ...any) {}
	if *verbose {
		logf = func(f string, a ...any) { fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...)) }
	}

	var roots *x509.CertPool
	if *caFile != "" {
		b, err := os.ReadFile(*caFile)
		if err != nil {
			fatal("读取 CA 失败: %v", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(b) {
			fatal("CA 文件里没有可用的 PEM 证书")
		}
	}

	cfg := acproto.Config{
		Server:    *server,
		Username:  *user,
		Password:  *pass,
		Insecure:  *insecure,
		RootCAs:   roots,
		PinSHA256: *pin,
		Mobile:    *mobile,
		NoDTLS:    !*useDTLS,
		Logf:      logf,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	e := vpn.New(cfg)
	info, err := e.Connect(ctx)
	if err != nil {
		fatal("%v", err)
	}
	defer e.Close()

	fmt.Printf("隧道参数: 地址=%s/%d 网关=%s DNS=%v MTU=%d DPD=%s\n",
		info.Address, info.Prefix, info.Server, info.DNS, info.MTU, info.DPD)
	if info.DTLS != nil {
		fmt.Printf("DTLS 会话: 端口=%d MTU=%d\n", info.DTLS.Port, info.DTLS.MTU)
	} else {
		fmt.Println("DTLS: 服务器未启用")
	}

	if *simulate {
		sim, err := vpn.NewSimLink(info.Address, info.Prefix, info.MTU)
		if err != nil {
			fatal("创建模拟网卡失败: %v", err)
		}
		defer sim.Close()
		if err := e.Attach(sim); err != nil {
			fatal("挂载模拟网卡失败: %v", err)
		}
		fmt.Println("模拟网卡已挂载（全部流量走 VPN）")
		if *get != "" {
			if err := httpGet(ctx, sim, *get); err != nil {
				fmt.Printf("HTTP 测试失败: %v\n", err)
			}
		}
		if *dnsName != "" {
			if len(info.DNS) == 0 {
				fmt.Println("DNS 测试失败: 服务器没有下发 DNS")
			} else if err := dnsQuery(ctx, sim, info.DNS[0].String()+":53", *dnsName); err != nil {
				fmt.Printf("DNS 测试失败: %v\n", err)
			}
		}
	}

	// Report traffic and wait, or until the tunnel dies.
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	deadline := time.After(*wait)
	for {
		select {
		case <-deadline:
			goto done
		case <-ctx.Done():
			goto done
		case <-t.C:
			rx, tx := e.Stats()
			st, _ := e.State()
			fmt.Printf("状态=%s 接收=%d 字节 发送=%d 字节\n", st, rx, tx)
		}
	}
done:
	fmt.Println("断开中 …")
}

func dnsQuery(ctx context.Context, sim *vpn.SimLink, server, name string) error {
	q := make([]byte, 12)
	q[0], q[1] = 0x4b, 0x51 // ID
	q[2] = 0x01             // RD
	q[5] = 1                // QDCOUNT
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("域名标签无效: %q", label)
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1) // root, QTYPE=A, QCLASS=IN
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := sim.DialContext(cctx, "udp", server)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Write(q); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || buf[0] != 0x4b || buf[1] != 0x51 {
		return fmt.Errorf("响应无效（%d 字节）", n)
	}
	rcode := buf[3] & 0x0f
	answers := int(buf[6])<<8 | int(buf[7])
	if rcode != 0 {
		return fmt.Errorf("DNS RCODE=%d", rcode)
	}
	fmt.Printf("DNS 响应: %s 返回 %d 条应答（%d 字节，UDP over VPN）\n", name, answers, n)
	return nil
}

func httpGet(ctx context.Context, sim *vpn.SimLink, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := sim.DialContext(cctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("连接 %s 失败: %w", addr, err)
	}
	defer conn.Close()
	req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: KeqVPN\r\n\r\n", host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	body, err := io.ReadAll(io.LimitReader(conn, 64*1024))
	if len(body) > 0 {
		fmt.Printf("HTTP 响应（%d 字节）:\n%s\n", len(body), string(body))
	}
	return err
}

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "错误: "+f+"\n", a...)
	os.Exit(1)
}
