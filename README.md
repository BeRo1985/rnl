> [!IMPORTANT]
> The primary repository has moved to [git.rosseaux.net/BeRo1985/rnl](https://git.rosseaux.net/BeRo1985/rnl).
> This GitHub repository is kept up-to-date via push mirroring.

# Warning

RNL including its cryptography code is non-audited so far, thus RNL is only intended for real-time games and multimedia applications without processing of any with critical data, but not for serious applications with critical data!

# Description

RNL stands for "Realtime Network Library" 
 
RNL is an UDP-based network library for real-time applications and games, inspired by ENet, yojimbo, libgren, and so on.

RNL is designed around common patterns used in real-time games, which are simulation bound, not I/O bound, and completely stateful, so async IO does not make a lot of sense. Thus the RNL core design is single-threaded, not multi-threaded. But you can use multiple TRNLHost instances inside multiple different threads (one to very few instances per one thread), so that you can host multiple network game matches at the same machine, as long as this one machine is strong and fast enough for hosting multiple network game matches at the same time.

And at game client side, the whole network stuff should run, if possible, in an own (also if possible, CPU-core-pinned) thread, for possible few interferences and other similiar problems. (offtopic: the same also applies to the audio thread, unless one likes possible audio buffer underrun issues and so on, when it did not get enough CPU time at the right time points. :-) )
 
And for larger games with masses of clients in a single game world, you should use several subdivided TRNLHost instances, so that each TRNLHost must handle only few connected clients, in multiple threads and that in turn on multiple physical dedicated servers, which also in turn may communicate with each other to mimic the impression of a single very large game world. At least a single TRNLHost instance is rather designed for typical low client numbers, as these
are the typical case for egoshooters, racing games, and so forth. Or in other words for large game worlds with masses of clients: Divide and conquer (for example with partially sector-border overlapping game world sectors for just as an example of an divide-and-conquer concept idea)

# Support me

[Support me at Patreon](https://www.patreon.com/bero)

# Features

   - Mostly fully object oriented code design
   - IPv6 support
   - Cross platform
       - Windows (with FreePascal and Delphi)
       - Linux (with FreePascal)
       - *BSD (with FreePascal)
       - Android (with FreePascal and Delphi)
       - Darwin (MacOS(X) and iOS) (with FreePascal and Delphi)
   - UDP-based protocol
   - [Optional Steamworks transport and mixed UDP/Steam hosts](#steamworks-and-udp) in RNL.pas
   - Sequencing
   - Channels
       - With following possible free configurable channel types: 
           - Reliable ordered
           - Reliable unordered
           - Unreliable ordered
           - Unreliable unordered
           - Reliable sequenced, negotiated with an ordered fallback
       - Per-channel priorities, byte-weighted scheduling and optional queue limits with send feedback
       - Replacement of pending state updates and per-channel expiration of unreliable messages
   - Optional datagram acknowledgments for mixed and unreliable traffic
   - [Bit packing and delta serialization](#application-payloads) in a separate Pascal unit
   - [Versioned C API](src/capi/README.md) for transports, host and channel configuration, token
     validators, polling or callbacks, scatter/gather sends, statistics and thread-local diagnostics
       - [Local package builds](src/capi/README.md#local-packages) for native libraries, NuGet, Cargo and Python
       - [C#, Rust and Python examples](examples/bindings/README.md) with a binary echo and a Steam test
   - [Loopback benchmarks](src/benchmarks/README.md) and [snapshot latency and memory measurements](src/tests/README.md#snapshot-profile)
   - [CI matrix](src/tests/README.md#ci-matrix) for Linux, macOS and Windows. The workflow is kept locally and is not published on GitHub.
   - Reliability
   - Fragmentation and reassembly
   - Aggregation
   - Adaptability
   - Portability
   - Possibility of using a peer-to-peer model or even a mixed peer-to-peer and client/server hybrid model instead only a pure client/server model, and of course also of a classic client/server model 
   - Cryptographically secure pseudo-random number generator (CSPRNG)
       - Based on arc4random but with ChaCha20 instead RC4 as the basic building block
       - Multiple sources of entropy (because you should never trust a single source of
         entropy, as it may have a backdoor)
           - Including usage of the rdseed/rdrand instructions on newer x86 processors as an optional additional quasi-hardware-based entropy source, if these instructions are supported by the current running processor
   - Mutual authentication
       - Based on a Station-to-Station (STS) like protocol, which assumes that the parties have signature keys, which are used to sign messages, thereby providing minification security against man-in-the-middle attacks, unlike the basic plain Diffie-Hellman method without any so such extensions.
       - Long-term private/public keys are ED25519 keys and are used only for signing purposes
   - Forward secrecy using elliptic curve ephemeral Diffie-Hellman (curve 25519)
       - The consequence of this along other facts is that each connection always has new different private and public short-term keys on both sides and therefore also new shared secret short-term keys
       - Short-term private/public keys are X25519 keys and the short-term shared secret key is using only for AEAD-based ciphering purposes
   - Authenticated Encryption with Associated Data (AEAD) packet encryption
       - Based on ChaCha20 as cipher and Poly1305 as cryptographic message authentication code
   - Replay protection of application packet data
       - Based on various protection mechanisms at the connection establishment phase and encrypted packet sequence numbers
   - Delayed connection establishment mechanism as an additional attack surface minification mechanism
   - Connection and authentication tokens (as an optional option, where you should have a separate out-of-band communication channel, for example a HTTPS-based master backend for to generate and handle this stuff) as an additional attack surface minification mechanism against DDoS amplification attacks
       - Connection token are transferred in clear text, so that they are checked in a fast way at the first ever data packet from a connection attempt, without the need to decrypt the connection token first before it is possible to check the token, so in order to save CPU time in this point. This option is primarily for use in against DDoS amplification attacks, which means that the server will not respond straight away if the connection token does not match at the first ever data packet from a connection attempt, and thus DDoS amplification attacks would simply go into the nothing. Consequently, these tokens should only be valid for a short period of time, which also applies to the master backend side of your infrastructure.
       - Authentication tokens are transferred encrypted, after the private/public key exchange, shared secret key generation, etc. were successfully processed. Authentication tokens, in contrast to the connection token, are NOT a countermeasure against DDoS-category attacks, but rather authentication tokens are, as the name suggests, only for separate out-of-band communication channel authentication purposes, in other words, as additional protection against unauthorized connections, where you can check it in more detail on your master backend side of your infrastructure, before the "client" can connect to the real server, where all the real action happens.
   - Connection attempt rate limiter
       - Configurable with two constants, burst and period
       - Relay aware: an address which was declared as a relay is limited on two levels at once, a
         bucket per client behind it and a ceiling for the relay as a whole. Behind a relay every
         client arrives under the same address, so a single bucket would let any one of them lock out
         all the others; the clients are told apart by the relayed port, which the relay assigns per
         allocation, and the ceiling is what keeps that from being a way around the limit
   - Configurable bandwidth rate limiter
   - Optional virtual network feature (for example for fast network-API-less local loopback solution for singleplayer game matches, which should be still server/client concept based)
   - Network interference simulator (for example for testcases and so on)
       - Configurable simulated packet loss probability (each for incoming and outgoing packets)
       - Configurable simulated latency (each for incoming and outgoing packets)
       - Configurable simulated jitter (each for incoming and outgoing packets)
       - Configurable simulated duplicate packet probability (each for incoming and outgoing packets)
   - Dynamic connection challenge request response difficulty adjustment mechanism
       - Configurable with a factor value
       - Based on history-smoothing-frames-per-second-style determination mechanism, but just instead frames per second, connection attempts per second
   - More compression algorithms as choices
       - Deflate (a zlib bit-stream compatible LZ77 and canonical Huffman hybrid, only fixed-static-canonical-huffman in this implementation here on compressor side, but the decompressor side is full featured)
       - LZBRRC (a LZ77-style compressor together with an entropy range coder backend)
       - BRRC (a pure order 0 entropy range coder)
   - CRC32C instead CRC32 (without C at the end), and CRC32 (IEEE) as well, which STUN needs for its
     FINGERPRINT attribute
   - Optional handshake transcript binding
       - The signatures of the mutual authentication cover the whole transcript of the handshake,
         including the fields which travel in clear text, rather than only the two ephemeral keys
       - Three modes, off, allowed and required. Off by default, so that existing code keeps behaving
         exactly as it did, down to the same bytes on the wire and the same protocol version; only
         required is fully safe, and allowed exists as a migration step and can be downgraded by an
         attacker rewriting one clear text version field, which is why it says so here
       - The long term public key the counter side proved possession of is available on every
         connection and can be pinned
   - Optional single stage certificates for the mutual authentication
       - One public key of an issuing authority in the client's configuration instead of one pinned key
         per server, which is what pinning cannot do: key rotation, and several servers behind one name.
         Several authority keys are accepted at once, so that rotating the authority itself is not a
         flag day either
       - No chain, no ASN.1, no revocation list. Subject, issuer signature and two validity fields, 104
         bytes, in a fixed area which is all zero when there is none. It does not carry the subject's
         public key although that is what it vouches for: the key is already in the payload as the one
         which signed the handshake, and the signature covers it from there, so there cannot be a second
         copy disagreeing with the first
       - The subject is opaque and RNL never interprets it. No host name concept, no wildcard matching,
         no case folding, no parsing; the issuer puts whatever the deployment uses as an identity into
         it and the client compares byte for byte. That is deliberate: every serious failure of X.509
         name handling comes from the library trying to understand names
       - Validity as two counts of minutes since 1 January 2026, zero for no bound. Minutes rather than
         days because the most useful shape is a short lived certificate issued per session by the same
         thing that already hands out connection and authentication tokens. The wall clock is set by the
         application rather than read from the operating system, and a certificate with a validity
         period is refused outright where there is no clock to hold it against
       - Checked before the client hands over its authentication token, which is the real gain rather
         than the rotation: the server's identity travels in the packet before the one carrying the
         token, so a bearer token is only ever given to a server which has proved who it is
       - Entirely opt in. Without a configured certificate and without an authority key, nothing about
         a handshake changes
   - NAT traversal
       - Candidate gathering: one host candidate per local interface address and socket, one server
         reflexive candidate per STUN server which answers, and a relayed one if a relay is in front
         of the network. Priority and foundation as RFC 8445 computes them, plus serialisation, so
         that the application can carry candidates over whatever signalling it already has
       - STUN client (RFC 8489). FINGERPRINT is included and checked, which is what makes it possible
         for STUN and RNL to share one socket. Usable during startup, and also while a host is being
         serviced, in which case the host answers its own binding requests out of its receive path
       - NAT behavior discovery, split the way RFC 4787 splits it. The mapping behavior comes from
         two servers on different hosts, the filtering behavior from RFC 5780 CHANGE-REQUEST where a
         server offers it and stays unknown where none does. From the two of them plus the counter
         side's, the viability of a direct connection can be predicted before it is attempted rather
         than after a ten second timeout
       - Hole punching. The handshake repetition fans out over every pairing of a local socket with a
         remote candidate, bounded per round so that a candidate list from the counter side cannot
         turn this host into a sender of padded datagrams at every address in it. A four byte punch
         packet opens a mapping without starting a connection, for the side which is being called
       - Two sides connecting to each other at the same time end up with one connection rather than
         two, resolved by comparing the random salts both sides exchange anyway, without a protocol
         field for it
       - One socket per named local address instead of one per address family, for a host which wants
         to decide which interfaces it is reachable on. A peer then keeps the socket its handshake ran
         over, because an answer has to leave where the question came in
   - TURN relay (RFC 8656) for the case a direct path cannot be had at all
       - As a network decorator, so that host and peer never learn about it
       - Allocate, Refresh, CreatePermission and ChannelBind, long term credentials with both
         MESSAGE-INTEGRITY and MESSAGE-INTEGRITY-SHA256, realm and nonce handling including the
         STALE_NONCE retry
       - ChannelData once a channel is bound, which replaces the thirty six bytes of a Send indication
         around every datagram with four. Channel numbers are let go of when they go quiet and come
         back into circulation after the delay RFC 8656 requires
       - IPv6 allocations through REQUESTED-ADDRESS-FAMILY, asked for only where it is needed, since
         the attribute is comprehension required and a relay which does not know it would refuse
       - UDP, TCP, DTLS or [TLS 1.3 over TCP](#turn-over-tls) between the client and the relay
   - [DTLS 1.2 and 1.3 server over UDP](#serving-dtls) in Pascal
       - A stateless cookie check binds the ClientHello to its source address and port before
         the listener allocates a connection, performs key exchange or sends a certificate
       - Shared ECDSA credentials with the HTTPS server, ChaCha20-Poly1305, P-256 key exchange
         with Extended Master Secret for 1.2, X25519 or P-256 for 1.3
       - Fragmented certificate flights, retransmission timers, selective acknowledgments for
         1.3, per-epoch replay protection and a [UDP echo example](examples/dtlsserver/dtlsserver.dpr)
   - DTLS client (RFC 6347 for 1.2, RFC 9147 for 1.3), written for the relay transport above and
     owning no socket and no clock of its own, so that a handshake can be driven a datagram at a
     time in a test with the clock held still
       - One cipher suite each, and the same one twice: ECDHE-ECDSA with ChaCha20-Poly1305 for 1.2,
         TLS_CHACHA20_POLY1305_SHA256 for 1.3. RNL already has that cipher for its own packets, so
         the record layer is new code and the cryptography under it is not
       - 1.2 is tried first and 1.3 second where the version is left open, because 1.2 is what is
         actually deployed on relays today. Fragmented handshake messages are reassembled in any
         order and with overlap, flights are retransmitted with a doubling wait, and 1.3 sends and
         reads the ACK of RFC 9147 section 7 so that a lost record does not cost a whole flight
       - x25519 and secp256r1 shares both go out, since deployments disagree about which they want,
         and the key exchange signature is checked against what the certificate actually carries
       - Certificate verification the way RFC 5280 section 6 lays it out: signatures, issuer names,
         basic constraints, key usage, path length, validity and the host name, over a DER reader
         which parses no more of X.509 than that comes to. P-256 and P-384 with SHA-256 and SHA-384
       - Or, instead of all of it, the SHA-256 of the certificate's own bytes against a configured
         value. That is the case a relay one runs oneself is: no authority to appeal to, often no
         trustworthy clock, and a host name which is whatever DNS says today. Several fingerprints
         are accepted at once so that replacing a certificate is not a flag day. What pinning does
         not replace is the reader - the key that checks the handshake signature sits inside the
         certificate either way
       - Raw public keys (RFC 7250), which is what pinning was reaching for anyway: a certificate
         that exists only to carry a key, signed by nobody in particular, is a wrapper around the
         one thing a pin was ever going to look at. Off by default and only offered where a
         fingerprint is what recognises the peer, since without a certificate there is no chain, no
         issuer, no validity and no name for anything else to judge - and because the extension
         changes the ClientHello of every handshake, including those against relays which have
         never heard of it. Only the server side of it is offered: the other half says what this
         end could present, and this end presents nothing
   - TLS 1.3 client over TCP (RFC 8446), like the DTLS client above owning no socket and no clock of
     its own: bytes go in, bytes come out, and whoever holds the connection moves them
       - TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256, x25519 and
         secp256r1, SNI, ALPN, HelloRetryRequest with cookie, middlebox compatibility mode, KeyUpdate
         and close_notify. Nothing below 1.3 is offered or accepted: a server which only speaks 1.2 is
         refused, not negotiated down to
       - Certificates are checked the way the DTLS client checks them, and that now includes RSA:
         keys of 2048 to 8192 bits, PKCS#1 v1.5 in the certificates and RSA-PSS in CertificateVerify.
         A path ends at the first certificate the trust store vouches for, so a server which sends a
         cross-signed root along with its chain is not judged by the extra certificate
       - Tested against a stub server with nine honest and twenty three deliberately broken
         behaviors, against OpenSSL, and against the servers of the public web
   - [TLS 1.3 server and HTTPS](#serving-https) in Pascal, with the same record layer, cipher suites
     and key exchange groups as the client
       - ECDSA server certificates on P-256 or P-384, deterministic signatures (RFC 6979), PEM chains
         and unencrypted PKCS #8 or SEC 1 keys
       - [Self-signed X.509 server certificates](#self-signed-server-certificates) with a fresh P-256
         key, DNS and IP subject alternative names, PEM export and SHA-256 fingerprints
       - SNI, ALPN, a HelloRetryRequest for a missing key share, KeyUpdate in either direction and
         independent read and write shutdown
   - AES-CBC (NIST SP 800-38A) for existing formats with separate authentication
       - `TRNLAES.EncryptCBC` and `DecryptCBC` operate on whole blocks, including in place. The
         caller provides a fresh unpredictable IV for each message. Both calls update it to the
         last ciphertext block so processing can continue in chunks. Padding and authentication
         belong to the enclosing format. Verify the authentication tag before decrypting.
   - AES-GCM (NIST SP 800-38D)
       - Constant time in plain Pascal: bitsliced AES with the Boyar-Peralta S-box and a GHASH
         without tables, so that no memory access depends on the key or the data
       - AES-NI with PCLMULQDQ on x86-64 and AES with PMULL on ARMv8, chosen at run time from CPUID
         or HWCAP. RNLPurePascal leaves only the Pascal path. The self test holds both paths against
         each other and against vectors generated with OpenSSL
   - RSA signature verification, Montgomery arithmetic on 32 bit limbs, PKCS#1 v1.5 checked by
     encoding and comparing rather than by parsing, and PSS. Verification only: RNL holds no RSA
     private key and signs nothing with RSA
   - System root certificates. TRNLX509TrustStore reads PEM and DER from memory, files and
     directories, and the store of the operating system: crypt32 on Windows (loaded at run time),
     /etc/ssl/cert.pem on Darwin, the usual bundle files and /etc/ssl/certs on Unix, and the cacerts
     directory on Android
   - HTTP/1.1 client over TCP or TLS, made for fetching files rather than for browsing. Blocking,
     one request at a time per client object
       - GET, HEAD and POST, Content-Length, chunked and close delimited bodies, keep-alive per host
         with one retry when the server has closed an idle connection in the meantime
       - Redirects up to a configurable limit, relative ones resolved per RFC 3986. A 303, and a 301
         or 302 after a POST, become a GET; 307 and 308 keep method and body. Authorization and
         Cookie headers are not passed on to another host
       - Downloads into a stream with the SHA-256 of what arrived computed on the way, resumable
         with Range: a server which ignores the range replaces the partial file instead of having
         its whole file appended to it, and one which answers with a different range is refused
       - Response framing per RFC 9112 section 6.3, including the rules against request smuggling:
         Transfer-Encoding beats Content-Length, and a connection which carried both is not reused
       - Timeouts on every wait, a progress callback which can cancel, host mapping in the manner of
         curl's --resolve, and certificate pinning as an alternative to the trust store
   - Hash primitives
       - SHA-512 and BLAKE2B for the handshake, plus SHA-256, SHA-1 and MD5 for what STUN and TURN
         need of them. SHA-1 and MD5 are only ever used for the credentials of a relay which speaks
         the older revision, never for anything RNL itself protects, and can be switched off
       - One HMAC implementation for all of them, over a descriptor of the hash rather than a generic
         type parameter, so that it compiles on FreePascal and Delphi alike
   - Cryptography self test callable at run time, so that a build can prove its own primitives against
     the published test vectors instead of assuming them
   - Adaptive congestion control, off by default. It uses queueing delay, observed loss and
     confirmed delivery rate to pace outgoing traffic. The optional datagram feedback covers
     unreliable data as well as reliable data. [Transport tests](src/tests/README.md) exercise
     mixed traffic, competing flows, changes in capacity and latency under load
   - LAN service discovery, as a server which answers browse requests and a client which sends them.
     Each answer carries up to 255 bytes of metadata which the application chooses, and that metadata
     is writable while the server is running: a lobby which fills up publishes its new seat count to
     the next browse request without the discovery thread being torn down and set up again
   - The outgoing bandwidth limit of a host is divided among its peers by a per peer weight instead
     of being a single budget which whoever is dispatched first empties. The order in which peers are
     dispatched rotates as well, since a share nobody can reach is not a share
   - And a lot of more stuff  . . .

# TURN over TLS

Set the relay address and its TLS listening port explicitly. The stream carries TURN control
messages, indications and padded ChannelData frames. The relay still forwards UDP to the peer.
RNL offers the [RFC 7443](https://www.rfc-editor.org/rfc/rfc7443.html) ALPN value `stun.turn`.
The relay must support TLS 1.3.

This example uses an IPv4 relay. `Verification` is a `TRNLDTLSVerification`, shared by the TLS
and DTLS APIs. `Pin` holds the 32-byte SHA-256 digest of the expected leaf certificate in DER
form, obtained from the relay operator.

```pascal
Verification.InitializeFingerprints;
Verification.AddFingerprint(Pin);
Relay:=TRNLTURNNetwork.Create(Instance,UDP,RelayAddress,UserName,Password);
Relay.Transport:=RNL_TURN_TRANSPORT_KIND_TLS;
Relay.TLSServerName:='relay.example.org';
Relay.TLSVerification:=Verification;
Host:=TRNLHost.Create(Instance,Relay);
Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
```

For chain validation use `Verification.InitializeChain(HostName,TrustStore,UnixTime)` with
the expected DNS name, trusted roots and current Unix time. Keep that store alive for the
connection. SNI alone supplies no trust. Configure the relay before starting the host and
free the host before the relay, then its underlying network. `TLSTimeout` defaults to 10,000 ms
for TCP connection setup and the TLS handshake together. A failed handshake or allocation
fails the TLS bind. Set `RequireRelay` to opt into mandatory allocation with UDP, TCP or DTLS.
See the [coturn test](src/tests/README.md#turn-over-tls) for a complete example.

# Transport options

The default settings preserve the existing handshake and channel formats. Configure the two
extensions independently on each host before connecting. Both use `TRNLProtocolExtensionMode`.

| Mode | Behavior |
| --- | --- |
| `Off` (default) | Omit the feature from the offer and decline it on incoming connections. |
| `Allowed` | Use the feature when both hosts offer it. Fall back otherwise. |
| `Required` | Only establish connections that support the feature. An older endpoint may time out. |

```pascal
Host.DatagramAckMode:=TRNLProtocolExtensionMode.Allowed;
Host.ReliableSequencedMode:=TRNLProtocolExtensionMode.Allowed;
Host.ChannelTypes[0]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
Host.ChannelTypes[1]:=RNL_PEER_UNRELIABLE_ORDERED_CHANNEL;
Host.ChannelTypes[2]:=RNL_PEER_RELIABLE_ORDERED_CHANNEL;
Host.CongestionControl:=true;
```

The request advertises capabilities in the protocol patch word. The high byte `$E5` identifies
an offer. The responder intersects the low byte with its own supported and enabled bits, so
`$E507` selects at most `$E503` today. Other high bytes remain ordinary revisions. Builds from
before the extensions ignore the patch word and reply with zero. The selected bits enter
the challenge calculation and, when enabled, the signed transcript. `TranscriptBindingMode`
remains independent. After connection, check `Peer.DatagramAcks` and `Peer.ReliableSequenced`.

**Datagram acknowledgments** use the existing encrypted sequence number and a 64-bit reception
bitmap. A report occupies 17 bytes inside a normal packet. Reports may overlap. Pure reports
elicit no reply. A bounded history of 4,096 sends per peer records sizes and times. The sender
counts each confirmed datagram once, using its RNL size after compression, excluding IP and UDP.
`AcknowledgedDatagrams` and `LostDatagrams` count confirmations and timeouts. Feedback can itself
be lost or delayed. History entries overwritten before feedback arrives leave the sample.
Only reliable channel acknowledgments retire reliable fragments. Unreliable data is never retried.

Without this extension, `DeliveryRate` and `MaximumDeliveryRate` measure confirmed reliable
blocks. During mixed traffic, the controller avoids using that partial rate as a ceiling on the
whole connection. The recent send volume limits probing when the application has little to send.

**Reliable sequenced** is useful for a lobby state or selection that supersedes earlier values.
Each new state replaces the previous one, including unsent fragments and retries. The latest
state is retransmitted until acknowledged, subject to normal connection and retry limits.
An eight-byte generation on data and acknowledgments separates successive fragment windows.
Use the same channel type at both ends. With the extension inactive, this slot uses
`RNL_PEER_RELIABLE_ORDERED_CHANNEL`, which is also the type to configure on an older endpoint.
Ordered fallback delivers each accepted message in order. Other channel layouts must still match.

## Scheduling and queue limits

These settings are local. The original FIFO is used by default. Setting a priority or weight
enables scheduling for the peer, including data already waiting for the rate limiter.
Lower priorities run first (zero is highest). Within one priority, deficit round robin
shares bytes according to positive weights, initially one. A continuously busy higher
priority can starve lower priorities. Protocol control blocks retain precedence.

```pascal
Peer.Channels[0].Priority:=1;
Peer.Channels[0].Weight:=4;
Peer.Channels[1].Priority:=0;
Peer.Channels[1].MaximumOutgoingUnreliableMessageAge:=50;
Peer.Channels[1].ReplacePendingMessages:=true;
Peer.Channels[2].Priority:=1;
Peer.Channels[2].Weight:=1;
Peer.Channels[2].MaximumOutgoingMessages:=32;
Peer.Channels[2].MaximumOutgoingBytes:=1024*1024;
if not Peer.Channels[2].TrySendMessageData(Data,Size) then begin
 // The application retains the data and can retry later.
end;
```

Queue limits default to zero (unlimited). `PendingMessages` and `PendingBytes` charge one
application payload until its last block leaves the queue or reliable window. Retries reuse the
reservation. These limits exclude protocol overhead. `TrySendMessage` and `TrySendMessageData`
return false on invalid size or insufficient space. A rejected replacement preserves the previous
state. The existing send procedures honor configured limits and record rejection in
`RejectedMessages` and the host's `TotalDroppedOutgoingMessages`.

`ReplacePendingMessages` coalesces messages before packetization on ordinary reliable channels.
Already assigned reliable sequence numbers remain committed. Unreliable channels can also retire
blocks waiting for pacing. `ReplacedMessages` counts retired payloads. An unreliable message's
age starts when it is enqueued, including time before the next service call. The channel inherits
the host limit by default. Set zero for no expiration or `High(TRNLUInt32)` to inherit again.

## Steamworks and UDP

`TRNLSteamNetwork` carries complete RNL datagrams over the Steamworks client API.
`TRNLCompositeNetwork` lets Steam and native UDP peers join **one** `TRNLHost`. Both paths
use the same handshake, peer events, channels, scheduling and encryption. Ordinary UDP packets
keep their existing format. The Steam path requires an RNL endpoint on both sides.

The following server setup assumes that the game already initialized Steam and runs its callback
loop. `GuestSteamID` is a 64-bit user ID obtained from an approved lobby member.

```pascal
UDP:=TRNLRealNetwork.Create(Instance);
Steam:=TRNLSteamNetwork.Create(Instance);
Steam.AllowPeer(GuestSteamID);
Network:=TRNLCompositeNetwork.Create(Instance,UDP,Steam);
Host:=TRNLHost.Create(Instance,Network);
Host.Address^.Port:=23000;
Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_AUTOMATIC);
```

For a Steam-only client, pass the Steam network directly to the host. A native client continues
to connect to the server's IP address and UDP port.

```pascal
Steam:=TRNLSteamNetwork.Create(Instance);
Steam.AllowPeer(OwnerSteamID);
Host:=TRNLHost.Create(Instance,Steam);
Host.Start;
Host.Connect(TRNLSteamNetwork.AddressFor(OwnerSteamID,23000),1);
```

* **Lifetime.** Free the host first, then the composite, then its two borrowed networks, then the
  instance. Use a single Steam network per client on the service thread. An existing Steam client
  retains ownership of callbacks and shutdown. Free the network before the game shuts Steam down.
* **Loading.** Only the Steam network constructor loads the runtime. It looks next to the executable
  for `steam_api64.dll`, `steam_api.dll`, `libsteam_api.so` or `libsteam_api.dylib`. Pass a trusted
  absolute path as the second argument for another location. RNL uses the flat API with networking
  messages v002 and sockets v012. Builds need no Steam SDK headers, Pascal bindings or import library.
  To let RNL initialize a standalone client, use `TRNLSteamNetwork.Create(Instance,'',true)` and
  call `Steam.RunCallbacks` regularly from the main loop. Only the owner shuts the client down.
* **Errors.** Catch `ERNLSteamNetwork` at construction to offer UDP-only play when the runtime or
  client is unavailable. `ERNLException` is the common base of `ERNL`, `ERNLRealNetwork` and
  `ERNLSteamNetwork`. Existing handlers for `ERNL` retain their former scope.
* **Admission.** Call `AllowPeer` on both sides before connecting. The network periodically accepts
  sessions for those IDs and filters traffic even on existing sessions. Call `RemovePeer` on leave
  and disconnect the RNL peer. The application owns lobby policy. `Steam.LocalSteamID` identifies
  the local user. `TRNLSteamNetwork.SteamIDOf(Peer.Address^)` returns zero for IP peers.
* **Routing.** The composite reserves `fd72:6e6c:7374:6561::/64` for virtual addresses. Automatic
  mode shares a single ephemeral port with Steam. If the OS lacks IPv6 or the host explicitly uses
  IPv4 only, Steam shares the first bound IPv4 port. Native IPv6 destinations still require an IPv6
  socket. Set a fixed port when opening separate IPv4 and IPv6 sockets. Each virtual port has one
  consumer. The composite delegates DNS and IP candidate gathering to its primary network.
* **Framing.** Each [Steam message](https://partner.steamgames.com/doc/api/ISteamNetworkingMessages)
  uses destination channel `$524e0000 + port`. Two big-endian bytes give the source port, followed
  by one RNL datagram. The sender ID comes from Steam. Unreliable delivery with Nagle disabled
  leaves retransmission and ordering to RNL. The game should reserve these channels for RNL.

## Application payloads

[RNLSerialization.pas](src/RNLSerialization.pas) adds bounded, least-significant-bit-first
fields without changing RNL packets. The caller owns the buffers and supplies matching field
widths and baseline state. A delta stores one change bit followed by the new value only when
changed. `WriteDeltaBytes` and `ReadDeltaBytes` apply the same rule to every byte of a buffer.
Keep the encoded buffer separate from the state. Check every return value for invalid widths,
values that do not fit or truncated input.

```pascal
Writer.Initialize(@Buffer[0],SizeOf(Buffer));
if Writer.WriteBits(5,3) and Writer.WriteDelta(12,13,8) then begin
 Reader.Initialize(@Buffer[0],Writer.ByteCount,Writer.BitCount);
 if Reader.ReadBits(Kind,3) and Reader.ReadDelta(12,Value,8) then begin
  // Kind and Value are TRNLUInt64 variables holding 5 and 13.
 end;
end;
```

# Serving DTLS

The [DTLS example](examples/dtlsserver/dtlsserver.dpr) binds to IPv4 loopback, echoes one
authenticated datagram and closes the association. It serves one peer at a time. For a test with
temporary certificates and OpenSSL clients, run `bash src/tests/dtls.sh` from the repository root.

```sh
cd examples/dtlsserver
fpc -Mdelphi -O2 -Fu../../src -FU. dtlsserver.dpr
./dtlsserver fullchain.pem key.pem 4444
```

In another terminal, with a certificate for `localhost` and your CA in `root.pem`, try

```sh
printf 'hello\n' | openssl s_client -dtls1_2 -quiet -ign_eof -connect 127.0.0.1:4444 \
    -servername localhost -CAfile root.pem -verify_hostname localhost -verify_return_error \
    -cipher ECDHE-ECDSA-CHACHA20-POLY1305
```

## Integrating a UDP service

Create one `TRNLDTLSListener.Create(Generator,Credentials)` per worker. The generator and
[`TRNLTLS13ServerCredentials`](#integrating-an-http-handler) must outlive the listener.
Pass `false` as the third argument to allow only DTLS 1.3. The application owns the socket,
the monotonic millisecond clock and the table of connections keyed by remote address and port.

1. For an unknown peer, call `Listener.Accept(Peer,Packet,Size,Now,Reply,ReplySize,SizeOf(Reply))`.
   Send a nonempty reply back to that peer. A nil return means there is no connection to store.
   The initial challenge is a HelloVerifyRequest for 1.2 or a HelloRetryRequest for 1.3.
2. Store the returned `TRNLDTLSServer` and drain `PopOutgoingDatagram` immediately. Route subsequent
   packets to `Server.ProcessDatagram(Peer,Packet,Size,Now)`. Call `Server.Update(Now)` regularly
   even during silence. Drain outgoing datagrams after every operation, preserving packet boundaries.
3. Use `PopApplicationData` and `Send` for plaintext. Each send accepts up to
   `TRNLDTLSServer.MaximumApplicationSize` bytes. Application traffic starts after client Finished.
   The network can still lose or reorder datagrams.
4. Bound the number and idle lifetime of associations. Call `Close` for local shutdown, drain the
   remaining packets and free closed or failed connections.

Both ClientHellos must each fit one unfragmented handshake record. DTLS 1.3 needs an initial
X25519 or P-256 share. The server supports one X.509 identity and a full handshake per association.
Client certificates, session resumption, early data, connection IDs and key updates are unsupported.
DTLS 1.3 peers built with older RNL versions need updating together because the key schedule now
uses the [RFC 9147 datagram label prefix](https://www.rfc-editor.org/rfc/rfc9147.html#section-5.9).

# Serving HTTPS

The [HTTPS example](examples/httpsserver/httpsserver.dpr) listens on IPv4 loopback and answers
`GET /` with a small JSON health response. It handles one request per connection. With a certificate
valid for `localhost` and its matching private key, build and run it from the example directory.

```sh
cd examples/httpsserver
fpc -Mdelphi -O2 -Fu../../src -FU. httpsserver.dpr
./httpsserver fullchain.pem key.pem 8443
```

In another terminal, `curl --cacert root.pem https://localhost:8443/` verifies the server against
your CA. For a self-contained run with disposable local certificates, use `bash src/tests/https.sh`
from the repository root.

## Self-signed server certificates

Run `./httpsserver --self-signed 8443` for a disposable identity. The example prints the public
certificate and its SHA-256 fingerprint. Save the PEM block as `local.pem` and use
`curl --cacert local.pem https://localhost:8443/` for this run. A restart generates a new identity.

An application that needs the same identity across restarts can keep both PEM strings.

```pascal
Credentials:=TRNLTLS13ServerCredentials.CreateSelfSigned('localhost',
                                                         ['localhost','127.0.0.1','::1'],
                                                         CertificatePEM,PrivateKeyPEM);
try
 writeln(Credentials.FingerprintSHA256);
 // The listener and all its workers can use Credentials here.
finally
 Credentials.Free;
end;
```

Both outputs are `TRNLRawByteString`. The application controls storage. Protect the **unencrypted**
PKCS #8 key from the first write (for example with file mode 0600), keep it out of logs and
replace the pair together. Reload with `FromFiles` or `FromPEM`. For renewal,
`Credentials.Covers(['localhost','127.0.0.1','::1'],30*86400)` checks that all names match and
more than 30 days remain. It does not validate trust. Clients must explicitly trust the identity.

The common name takes 1 to 64 printable ASCII characters. Supply every service identity separately
in the [subject alternative names](https://www.rfc-editor.org/rfc/rfc9525.html), using ASCII DNS
names or bare IPv4 and IPv6 literals. The default certificate is a server leaf valid from one hour
before generation until 730 days afterwards. Only for applications that need a local trust anchor
like tau, passing `true` as the fifth argument enables certificate signing with
[CA=true and pathLenConstraint=0](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.9).
Trusting such a key also gives it authority to sign other leaf certificates.

## Integrating an HTTP handler

Load the credentials once with `TRNLTLS13ServerCredentials.FromFiles('fullchain.pem','key.pem')`.
The chain starts with the server certificate followed by its intermediates. Each listener uses a
single identity. Loading checks the private key against the leaf. The client checks trust, validity
and hostname. `FromPEM` takes the same data in memory. The constructor also accepts an array of
`TRNLX509ChainEntry` records in DER form and a big-endian private scalar of 32 or 48 bytes.

Each worker needs its own `TRNLRandomGenerator` and `TRNLHTTPConnection.Create(Network,Instance)`.
The credentials can be shared and must outlive the connections. After `Network.SocketAccept`,
the worker can pass the socket to the connection.

```pascal
try
 if Connection.AcceptTLS(Peer,Generator,Credentials,10000) then begin
  ServeRequest(Connection,Instance);
 end;
finally
 Connection.Close;
end;
```

`AcceptTLS` takes ownership of the socket even on failure. Its timeout in milliseconds covers the
whole handshake. It negotiates `http/1.1` when the client offers ALPN and accepts HTTP/1.1 without
ALPN. `Connection.ServerTLS.ServerName` exposes the requested SNI name. Treat it as client input.
The host handles HTTP framing, request limits, authentication and routing.

`Read` returns the number of plaintext bytes, zero on timeout and a negative value on termination.
`ServerTLS.State = TRNLTLS13Phase.Closed` indicates an authenticated peer close. A transport EOF
alone does not establish that a message is complete. `Write` can be called repeatedly for streaming
responses. On a failed write, close the connection. After a successful final response,
`ShutdownTLS(Timeout)` sends `close_notify` before `Close` releases the socket.

## Integrating an event loop

For a host that manages its own transport, create one
`TRNLTLS13Server.Create(Generator,Credentials,'http/1.1')` per connection and call `Start`.
Feed received bytes to `ProcessIncoming`, drain `PopOutgoing` after every operation, and retain
unsent bytes across short writes. Use `PopApplicationData` and `Send` for plaintext once the state
is `TRNLTLS13Phase.Established`. Enforce timeouts and backpressure in the host. On failure, drain
the alert and discard the connection. On normal shutdown, call `Close` and drain the final records.

The server implements TLS 1.3 with certificate-based server authentication. Older SSL/TLS versions,
RSA private keys, client certificates, session resumption and early data are unsupported.

# General guidelines for code contributors 

[General guidelines for code contributors](CONTRIBUTING.md)

# License

[zlib License](LICENSE)

# IRC channel

IRC channel #rnl on Freenode

 # Thanks

   - Thanks to Lee Salzman for ENet as inspiration for the base API design implementation ideas
   - Thanks to Glenn Fiedler for inspiration for security-oriented implementation ideas
   - Thanks to Sergey Ignatchenko ("No Bugs" Hare) for inspiration also for security-oriented implementation ideas

