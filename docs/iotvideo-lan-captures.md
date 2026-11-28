# LAN captures against a live IoTVideo camera

Hardware-in-the-loop follow-up to [protocol-iotvideo.md](protocol-iotvideo.md),
[crypto-and-auth.md](crypto-and-auth.md) and [camera-uploads.md](camera-uploads.md).
Target: our own Yoosee/Gwell camera, device id `7068931554`, SDK
`iotvideo/V1.4.10596.4.debug`, on our LAN. Interception only; no cloud impersonation.

## Method

ARP splice camera<->gateway + userspace IP forwarding (`ip_forward` not needed) +
nftables DNAT of `camera:443` to a local TLS proxy. Two practical notes:

- The camera **ignores gratuitous ARP replies**. Poisoning works with
  **ARP requests** (`op=1`, `psrc=<gateway ip>`, `hwsrc=<our mac>`), which update
  its cache from the request's sender fields.
- The camera **does not validate TLS certificates**, so the proxy reads its
  HTTPS in cleartext.

## Verified findings

### Relay frame length (answers protocol-iotvideo.md open item 2, in part)

Legacy `gute`/relay framing (magic `0x7F`, length in bytes 0..1) does **not** parse
the outer LAN relay frames. The outer IoTVideo relay header stores the total
length in bytes 2..3:

```
total = (frame[3] << 3) | (frame[2] & 7)
```

Matched 5066/5246 captured datagrams (96.6%); the rest are fragmented/multi-frame.
Byte 0 is usually `0xC0`, byte 1 a type/flags nibble
(`0x10,0x20,0x30,0x70,0x90,0xA0,0xB0,0xF0`). The inner payload carries control
records or an embedded `gute` frame / KCP segment. Decoder: `tools/iotvideo_relay.py`.

### Cloud snapshots are plaintext (answers camera-uploads.md open item 1, in part)

On motion/alarm the camera PUTs a JPEG to Tencent COS
(`vp-…-pic-…-cos.cloudlinks.cn`, `/<date>/<devid>/<ts>.jpg`,
`Content-Type: image/jpeg`). The body is a **plaintext JPEG**; only the transport
is TLS. The `x-cos-security-token`/`Authorization` headers are storage auth, not
content encryption. So a TLS MITM yields viewable snapshots with **no content
key** — unlike live video.

### Live video is application-layer encrypted (confirms the crux)

Live media rides P2P UDP as `gute` mode 2/3 (session key). Transport MITM does not
expose it. The session key comes from `R1` at certify; the certify key derives from
the cloud-issued P2P access token (64-byte hex, version `0x02`, key at `0x30`).
We captured only the *upload* token (48-byte, version `0x01`) — a different
credential. The P2P token refresh over HTTPS (`openapi-iot.cloudlinks.cn`) is
infrequent and was not observed, so the session key remains out of reach.

## Still unknown

- Exact wire bytes of init-info / calling / ListNat / certify (need a clean
  full-session capture from boot).
- Whether a LAN-only session can be completed with the device password alone
  (the `iv_check_set_lan_device_pwd` path), without the cloud token.

## Repro

Interpreter with `CAP_NET_RAW`/`CAP_NET_ADMIN`; nftables via `libnftables`.
Companion tooling lives in the `ha-yoosee` fork (`iotvideo/`): MITM, snapshot
MJPEG server, calling watcher.

## UPDATE: live video is plaintext on the cloud-recording path

Beyond snapshots, the camera uploads **live/recording video as plaintext MPEG-TS**
to Alibaba OSS (`vc-…-n03.cloudlinks.cn`, `PUT /<sha256>/<ts>.ts`,
`Content-Type: application/octet-stream`). Bodies are unencrypted TS (0x47 sync @
188B, PAT/PMT, H.264 640x360 + AAC). The TLS MITM exposes them with **no content
key**; reassembling in order yields continuous live video+audio (verified with
ffprobe / concatenated MP4).

So there are two media paths:
- **P2P live** (app live view): gute mode 2/3, session-key encrypted — not MITM-exposable.
- **Cloud recording/upload**: plaintext TS over TLS — MITM-exposable, no key.

This answers camera-uploads.md open item 2 for the upload direction: the camera
sends plaintext TS; the server does the HLS AES segmentation for app playback.
Companion tooling (HLS server / RTSP feeder) lives in the ha-yoosee fork `iotvideo/`.
