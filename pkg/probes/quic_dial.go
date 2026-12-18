package probes

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/mt-inside/print-cert/pkg/state"
)

// getQUICDial returns an http3.Transport Dial function which records the connection's details in responseData.
// QUIC has no transport handshake separate from TLS's, so the connection is deemed to start, and be established, when dialing begins.
func getQUICDial(responseData *state.ResponseData) func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
	return func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
		responseData.StartTime = time.Now() // start and connection times are an even worse concept with lazy connections like this
		log.Info("Dialing", "net", "udp", "addr", addr)

		// What quic.DialAddrEarly does, but by hand, so the addresses are known even if the handshake fails
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, err
		}
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			udpConn.Close()
			return nil, err
		}
		responseData.TransportConnTime = time.Now()
		log.Info("Connected", "to", udpAddr, "from", udpConn.LocalAddr())
		responseData.TransportLocalAddr = udpConn.LocalAddr()
		responseData.TransportRemoteAddr = udpAddr

		tr := &quic.Transport{Conn: udpConn}
		closeTransport := func() {
			tr.Close()
			udpConn.Close() // Transport.Close doesn't close a Conn it was given
		}

		// Returns once the handshake is complete. (It'd return earlier if 0-RTT were possible, but we never resume sessions)
		conn, err := tr.DialEarly(ctx, udpAddr, tlsCfg, cfg)
		if err != nil {
			closeTransport()
			return nil, err
		}
		go func() {
			<-conn.Context().Done() // Cancelled when the connection closes
			closeTransport()
		}()

		responseData.TransportVersion = conn.ConnectionState().Version

		return conn, nil
	}
}
