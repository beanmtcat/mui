package forward

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	"mui/internal/shared"
)

// ---- UDP

var ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Wildcard listeners isolate sessions by local destination as well as client.
// A zero local address keeps client-only sessions separate from pinned ones.
type udpSessionKey struct {
	client netip.AddrPort
	local  netip.Addr
}

func makeUDPSessionKey(client netip.AddrPort, local netip.Addr) udpSessionKey {
	if client.IsValid() {
		client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	}
	if local.IsValid() {
		local = local.Unmap()
	}
	return udpSessionKey{client: client, local: local}
}

func isWildcardListen(listen string) bool {
	if listen == "" {
		return true
	}
	addr, err := netip.ParseAddr(listen)
	return err == nil && addr.Unmap().IsUnspecified()
}

func validLocalUnicast(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() || addr == ipv4LimitedBroadcast {
		return false
	}
	return true
}

func validUDPReplySource(client netip.AddrPort, local netip.Addr) bool {
	if !client.IsValid() || !validLocalUnicast(local) {
		return false
	}
	clientAddr := client.Addr().Unmap()
	localAddr := local.Unmap()
	if clientAddr.Is4() != localAddr.Is4() {
		return false
	}
	if localAddr.Is6() && localAddr.IsLinkLocalUnicast() && localAddr.Zone() == "" {
		return false
	}
	return true
}

type udpSession struct {
	conn     *net.UDPConn
	target   *target
	remote   netip.Addr
	replyOOB []byte // Immutable per-session ancillary control data; nil unless pinning reply source IP.
	last     atomic.Int64
	// Per-session byte counters for the reply/request ratio alert in
	// udpReplies: serveUDP counts uplink, udpReplies counts downlink.
	up, down atomic.Int64
	warned   atomic.Bool
}

func (r *rule) serveUDP(listener *net.UDPConn, pktInfo bool) {
	defer r.svc.wg.Done()
	buffer := make([]byte, maxDatagram)
	var oob []byte
	if pktInfo && udpOOBInitSize > 0 {
		oob = make([]byte, udpOOBInitSize)
	}
	failures := 0
	backoff := 50 * time.Millisecond
	for {
		var (
			n      int
			oobn   int
			flags  int
			client netip.AddrPort
			err    error
		)
		if pktInfo {
			n, oobn, flags, client, err = listener.ReadMsgUDPAddrPort(buffer, oob)
		} else {
			n, client, err = listener.ReadFromUDPAddrPort(buffer)
		}
		if err != nil {
			if r.stopped() {
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient read errors get exponential back-off, as in
			// serveTCP; only a socket that stays broken is fatal.
			failures++
			if failures > 1000 {
				r.svc.fail(fmt.Errorf("转发 %q 读取 UDP 失败: %w", r.spec.Name, err))
				return
			}
			time.Sleep(backoff)
			if backoff < 2*time.Second {
				backoff *= 2
				if backoff > 2*time.Second {
					backoff = 2 * time.Second
				}
			}
			continue
		}
		failures = 0
		backoff = 50 * time.Millisecond
		var local netip.Addr
		if pktInfo {
			var truncated bool
			local, truncated = parseUDPLocalAddr(oob[:oobn], flags)
			clear(oob[:oobn])
			if truncated && len(oob) < udpOOBMaxSize {
				nextSize := len(oob) * 2
				if nextSize > udpOOBMaxSize {
					nextSize = udpOOBMaxSize
				}
				oob = make([]byte, nextSize)
			}
			if truncated || flags&udpMsgTruncFlag != 0 {
				continue
			}
			if !validUDPReplySource(client, local) {
				local = netip.Addr{}
			}
		}
		if r.trafficBlocked() {
			continue
		}
		if g := r.limits.Load(); g != nil && g.upBucket != nil && g.upBucket.rateBps() > 0 {
			if !g.upBucket.allowUDP(r.done, int64(n), r.svc.now) {
				continue
			}
		}
		key := makeUDPSessionKey(client, local)
		r.mu.Lock()
		session := r.sessions[key]
		r.mu.Unlock()
		if session == nil {
			if session = r.openSession(listener, key, pktInfo); session == nil {
				continue
			}
		}
		session.last.Store(time.Now().UnixNano())
		if sent, err := session.conn.Write(buffer[:n]); err == nil {
			r.stats.up.Add(int64(sent))
			session.up.Add(int64(sent))
			r.recordTraffic(int64(sent), 0)
		} else if !errors.Is(err, net.ErrClosed) {
			r.failedTarget(session.target)
		}
	}
}

// openSession never waits on the network: the destination address comes from
// the resolver's last answer and connecting a UDP socket sends nothing, so one
// new client cannot hold up the datagrams of all the others.
func (r *rule) openSession(listener *net.UDPConn, key udpSessionKey, pktInfo bool) *udpSession {
	var target *target
	var remote netip.Addr
	for _, t := range r.candidates() {
		if addr, ok := t.first(); ok {
			target, remote = t, addr
			break
		}
	}
	if target == nil {
		return nil // No name has resolved yet; the client will retry.
	}
	src := key.client.Addr().Unmap()
	if !r.allowedSource(src) {
		return nil
	}
	if !r.admit(src, &r.svc.udpTotal, maxUDPTotal, maxUDPPerRule, maxUDPPerSource) {
		return nil
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(remote, uint16(target.port))))
	if err != nil {
		r.release(src, &r.svc.udpTotal)
		return nil
	}
	r.svc.clients.record(r.spec, src, time.Now())
	session := &udpSession{conn: conn, target: target, remote: remote}
	if pktInfo {
		session.replyOOB = buildUDPReplyOOB(key.client, key.local)
	}
	session.last.Store(time.Now().UnixNano())
	r.relayMu.RLock()
	if state, manual := target.relayStatus(time.Now()); manual && state == shared.RelayDown {
		r.relayMu.RUnlock()
		_ = conn.Close()
		r.release(src, &r.svc.udpTotal)
		return nil
	}
	r.mu.Lock()
	r.sessions[key] = session
	r.mu.Unlock()
	r.relayMu.RUnlock()
	if pktInfo && len(session.replyOOB) == 0 && r.udpFallbackLogged.CompareAndSwap(false, true) {
		log.Printf("转发 %q 未取得 UDP 目标地址，回包源地址交由系统选择", r.spec.Name)
	}
	if r.stopped() {
		_ = conn.Close()
	}
	r.svc.wg.Add(1)
	go func() {
		defer r.svc.wg.Done()
		r.udpReplies(listener, key.client, session)
		r.mu.Lock()
		if r.sessions[key] == session {
			delete(r.sessions, key)
		}
		r.mu.Unlock()
		_ = conn.Close()
		r.release(src, &r.svc.udpTotal)
	}()
	return session
}

func (r *rule) udpReplies(listener *net.UDPConn, client netip.AddrPort, session *udpSession) {
	buffer := make([]byte, smallDatagram)
	for {
		_ = session.conn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		n, _, flags, _, err := session.conn.ReadMsgUDP(buffer, nil)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && time.Since(time.Unix(0, session.last.Load())) < udpIdleTimeout {
				continue
			}
			if !errors.Is(err, net.ErrClosed) && !(errors.As(err, &netErr) && netErr.Timeout()) {
				r.failedTarget(session.target)
			}
			return
		}
		if flags&syscall.MSG_TRUNC != 0 {
			// Larger than the buffer, so its tail is gone and it cannot be
			// forwarded. UDP senders cope with a lost datagram; from now on this
			// session can take the largest one.
			if len(buffer) < maxDatagram {
				buffer = make([]byte, maxDatagram)
			}
			continue
		}
		if r.trafficBlocked() {
			return
		}
		if g := r.limits.Load(); g != nil && g.downBucket != nil && g.downBucket.rateBps() > 0 {
			if !g.downBucket.allowUDP(r.done, int64(n), r.svc.now) {
				continue
			}
		}
		session.last.Store(time.Now().UnixNano())
		var (
			sent int
			werr error
		)
		if len(session.replyOOB) > 0 {
			sent, _, werr = listener.WriteMsgUDPAddrPort(buffer[:n], session.replyOOB, client)
		} else {
			sent, werr = listener.WriteToUDPAddrPort(buffer[:n], client)
		}
		if werr == nil {
			r.stats.down.Add(int64(sent))
			down := session.down.Add(int64(sent))
			r.recordTraffic(0, int64(sent))
			// A session that receives far more than it sends is likely
			// being used as an amplifier/reflector. Warn once per session.
			if !session.warned.Load() && down > 1<<20 && down > 10*session.up.Load() {
				session.warned.Store(true)
				log.Printf("转发 %q UDP 会话 %s -> %s 回复/请求比异常: down=%d up=%d, 可能被用作放大反射", r.spec.Name, client, session.remote, down, session.up.Load())
			}
		}
	}
}

func sourceOf(addr net.Addr) netip.Addr {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}
