// Versioned C entry points for the RNL host and channel API. No Pascal managed type crosses the ABI.
{ Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license.

  This software is provided 'as-is', without any express or implied warranty.
  In no event will the authors be held liable for any damages arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose, including commercial
  applications, and to alter it and redistribute it freely, subject to the following restrictions.

  1. The origin of this software must not be misrepresented. You must not claim that you wrote the
     original software. If you use this software in a product, an acknowledgment in the product
     documentation would be appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be misrepresented as
     being the original software.
  3. This notice may not be removed or altered from any source distribution. }
library RNLC;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}
{$booleval off}

uses {$ifdef unix}
      cthreads,
     {$endif}
     SysUtils,
     RNL;

const // Public ABI and result codes.
      RNL_C_ABI_VERSION=1;
      RNL_C_ERROR=-1;
      RNL_C_OK=0;
      RNL_C_REJECTED=1;
      // Transport selectors are independent of internal enumeration ordinals.
      RNL_C_UDP=0;
      RNL_C_STEAM=1;
      RNL_C_COMPOSITE=2;
      RNL_C_TURN_UDP=3;
      RNL_C_TURN_TCP=4;
      RNL_C_TURN_DTLS=5;
      RNL_C_TURN_TLS=6;
      RNL_C_DIAGNOSTIC_SIZE=512;

type // Diagnostics belong to the calling thread, including failures before there is a host.
     TRNLDiagnostic=array[0..RNL_C_DIAGNOSTIC_SIZE-1] of AnsiChar;

     // Caller-owned fixed-width result of a poll.
     TRNLClientEvent=packed record
      Kind,Peer,Channel,Size:TRNLUInt32;
     end;

     // The pointer is borrowed for the duration of a poll.
     PRNLClientEvent=^TRNLClientEvent;

     // Callbacks run during service and borrow their arguments only for the duration of the call.
     TRNLClientHandler=procedure(aContext:TRNLPointer;aEvent:PRNLClientEvent;aData:TRNLPointer); cdecl;
     TRNLClientValidator=function(aContext:TRNLPointer;aKind:TRNLUInt32;aToken:TRNLPointer):TRNLInt32; cdecl;

     // Each message fragment belongs to the caller until sendv returns.
     TRNLClientBuffer=record
      Data:TRNLPointer;
      Size:TRNLUInt32;
     end;
     PRNLClientBuffer=^TRNLClientBuffer;

     // The C layout has room for every channel, including channels currently disabled.
     TRNLClientKinds=array[0..RNL_MAXIMUM_PEER_CHANNELS-1] of TRNLUInt32;
     TRNLHostConfig=packed record
      ProtocolID:TRNLUInt64;
      MaxPeers,Channels,AllowIncoming,Interruptible:TRNLUInt32;
      IncomingBPS,OutgoingBPS,ReceiveBuffer,SendBuffer:TRNLUInt32;
      MTU,AllowFragmentation,MaxMessageSize,Compression:TRNLUInt32;
      ReliableWindow,SequenceWindow,KeepAliveWindow,ReliableAttempts:TRNLUInt32;
      UnreliableAgeMS,UnreliableDispatchLimit,CongestionControl,Binding:TRNLUInt32;
      DatagramAcks,ReliableSequenced,RequireCertificate,CurrentTimeMinutes:TRNLUInt32;
      TimeoutMS,PingMS,PingResendMS,DefaultRTTMS:TRNLUInt32;
      ConnectMS,ConnectSendMS,SaltMS,ShortTermKeyMS:TRNLUInt32;
      ChallengeMS,NonceMS,DisconnectMS,DisconnectSendMS:TRNLUInt32;
      BandwidthSendMS,FallbackMS,MinRTOMS,MaxRTOMS:TRNLUInt32;
      MinRTOLimit,MaxRTOLimit,CandidatesPerRound,STUNAttempts:TRNLUInt32;
      STUNTimeoutMS,HostBurst,HostPeriodMS,RelayPerPort:TRNLUInt32;
      RelayBurst,RelayPeriodMS:TRNLUInt32;
      Kinds:TRNLClientKinds;
     end;
     PRNLHostConfig=^TRNLHostConfig;

     // Queue counters include messages that have already entered the scheduler.
     TRNLChannelStats=packed record
      MaxBytes,PendingBytes,Rejected,Replaced:TRNLUInt64;
      Kind,Priority,Weight,MaxMessages,PendingMessages,EffectiveAgeMS:TRNLUInt32;
      Replace,MaxUnfragmented,PeerWeight,PendingOutgoing:TRNLUInt32;
     end;
     PRNLChannelStats=^TRNLChannelStats;

     // Caller-owned host counters with fixed offsets on both architectures.
     TRNLHostStats=packed record
      ReceivedBytes,ReceivedPackets,SoftSendFailures,DroppedMessages:TRNLUInt64;
      Peers,Port,IncomingBPS,OutgoingBPS:TRNLUInt32;
     end;
     PRNLHostStats=^TRNLHostStats;

     // A snapshot remains valid when the peer disconnects.
     TRNLPeerStats=packed record
      Acknowledged,Lost,SteamID:TRNLUInt64;
      MTU,MinimumRTT,QueueingDelay,DeliveryRate,IncomingBPS,OutgoingBPS,CongestionRate,Extensions:TRNLUInt32;
     end;
     PRNLPeerStats=^TRNLPeerStats;

     // One opaque handle owns all transport objects and the last delivered event.
     TRNLClientHost=class
      private
       fInstance:TRNLInstance;
       fNetwork:TRNLNetwork;
       fUDP:TRNLRealNetwork;
       fSteam:TRNLSteamNetwork;
       fComposite:TRNLCompositeNetwork;
       fRelay:TRNLTURNNetwork;
       fRelayFamily:TRNLAddressFamily;
       fHost:TRNLHost;
       fEvent:TRNLHostEvent;
       fStarted:boolean;
       fConnectionValidator,fAuthenticationValidator:TRNLClientValidator;
       fConnectionContext,fAuthenticationContext:TRNLPointer;
       function CheckConnection(const aHost:TRNLHost;const aAddress:TRNLAddress;
                                const aToken:TRNLConnectionToken):boolean;
       function CheckAuthentication(const aHost:TRNLHost;const aAddress:TRNLAddress;
                                    const aToken:TRNLAuthenticationToken):boolean;
       function FindPeer(const aID:TRNLUInt32):TRNLPeer;
      public
       constructor Create(const aChannels,aTransport:TRNLUInt32;const aLibrary:TRNLString;
                          const aInitialize:boolean);
       destructor Destroy; override;
     end;

threadvar Diagnostic:TRNLDiagnostic;

// A fixed buffer avoids transferring ownership or a managed thread variable across the ABI.
function ClientError(const aMessage:UTF8String):TRNLInt32;
var Count:TRNLSizeInt;
begin
 Count:=length(aMessage);
 if Count>high(Diagnostic) then begin
  Count:=high(Diagnostic);
  while (Count>0) and ((ord(aMessage[Count+1]) and $c0)=$80) do begin
   dec(Count);
  end;
 end;
 if Count>0 then begin
  Move(aMessage[1],Diagnostic[0],Count);
 end;
 Diagnostic[Count]:=#0;
 result:=RNL_C_ERROR;
end;

// Even a failure while formatting an exception must stay inside the shared library.
function ClientException:TRNLInt32;
begin
 try
  if ExceptObject is Exception then begin
   result:=ClientError(UTF8String(Exception(ExceptObject).Message));
  end else begin
   result:=ClientError('Unknown Pascal exception');
  end;
 except
  Diagnostic[0]:=#0;
  result:=RNL_C_ERROR;
 end;
end;

// Successful calls leave the most recent error on this thread available for inspection.
function rnl_last_error:PAnsiChar; cdecl;
begin
 result:=@Diagnostic[0];
end;

// The connection token is checked before allocating state for an incoming handshake.
function TRNLClientHost.CheckConnection(const aHost:TRNLHost;const aAddress:TRNLAddress;
                                        const aToken:TRNLConnectionToken):boolean;
begin
 result:=assigned(fConnectionValidator) and (fConnectionValidator(fConnectionContext,0,@aToken)=1);
end;

// The second token arrives inside the authenticated handshake.
function TRNLClientHost.CheckAuthentication(const aHost:TRNLHost;const aAddress:TRNLAddress;
                                            const aToken:TRNLAuthenticationToken):boolean;
begin
 result:=assigned(fAuthenticationValidator) and (fAuthenticationValidator(fAuthenticationContext,1,@aToken)=1);
end;

// No sockets are bound before the caller finishes configuring the host.
constructor TRNLClientHost.Create(const aChannels,aTransport:TRNLUInt32;const aLibrary:TRNLString;
                                  const aInitialize:boolean);
begin
 inherited Create;
 fEvent.Initialize;
 fInstance:=TRNLInstance.Create;
 if aTransport<>RNL_C_STEAM then begin
  fUDP:=TRNLRealNetwork.Create(fInstance);
 end;
 if aTransport in [RNL_C_STEAM,RNL_C_COMPOSITE] then begin
  fSteam:=TRNLSteamNetwork.Create(fInstance,aLibrary,aInitialize);
 end;

 // The host borrows exactly one network. Its owner frees the components in reverse order.
 case aTransport of
  RNL_C_STEAM:begin
   fNetwork:=fSteam;
  end;
  RNL_C_COMPOSITE:begin
   fComposite:=TRNLCompositeNetwork.Create(fInstance,fUDP,fSteam);
   fNetwork:=fComposite;
  end;
  else begin
   fNetwork:=fUDP;
  end;
 end;
 if aTransport<=RNL_C_COMPOSITE then begin
  fHost:=TRNLHost.Create(fInstance,fNetwork);
  fHost.MaximumCountChannels:=aChannels;
 end;
end;

// Event references must be released while their host still exists.
destructor TRNLClientHost.Destroy;
begin
 fEvent.Free;
 fHost.Free;
 fRelay.Free;
 fComposite.Free;
 fSteam.Free;
 fUDP.Free;
 fInstance.Free;
 inherited Destroy;
end;

// IDs are host-local and valid only until the disconnect or denial event.
function TRNLClientHost.FindPeer(const aID:TRNLUInt32):TRNLPeer;
var Peer:TRNLPeer;
begin
 for Peer in fHost.Peers do begin
  if TRNLUInt32(Peer.LocalPeerID)=aID then begin
   result:=Peer;
   exit;
  end;
 end;
 result:=nil;
end;

// Version of the binary interface, independent of the wire revision.
function rnl_abi_version:TRNLUInt32; cdecl;
begin
 result:=RNL_C_ABI_VERSION;
end;

// A null handle indicates invalid parameters or initialization failure.
function rnl_host_create(aChannels:TRNLUInt32):TRNLClientHost; cdecl;
begin
 result:=nil;
 try
  if (aChannels>0) and (aChannels<=RNL_MAXIMUM_PEER_CHANNELS) then begin
   result:=TRNLClientHost.Create(aChannels,RNL_C_UDP,'',false);
  end else begin
   ClientError('Expected 1 to 32 channels');
  end;
 except
  ClientException;
  result:=nil;
 end;
end;

// The original creation function remains a UDP shortcut. The path is optional UTF-8.
function rnl_host_create_ex(aChannels,aTransport:TRNLUInt32;aLibrary:PAnsiChar;
                            aInitialize:TRNLUInt32):TRNLClientHost; cdecl;
var Path:TRNLString;
begin
 result:=nil;
 try
  if (aChannels>0) and (aChannels<=RNL_MAXIMUM_PEER_CHANNELS) and
     (aTransport<=RNL_C_COMPOSITE) and (aInitialize<=1) then begin
   if assigned(aLibrary) then begin
    Path:=TRNLString(UTF8String(aLibrary));
   end;
   result:=TRNLClientHost.Create(aChannels,aTransport,Path,aInitialize<>0);
  end else begin
   ClientError('Invalid channel count, transport or Steam initialization flag');
  end;
 except
  ClientException;
  result:=nil;
 end;
end;

// Relay credentials are copied at creation. Secure transports require a binary SHA-256 leaf pin.
function rnl_host_create_turn(aChannels,aTransport:TRNLUInt32;aServer:PAnsiChar;aPort:TRNLUInt32;
                              aUser,aPassword:PAnsiChar;aPin:TRNLPointer;aPinSize:TRNLUInt32):TRNLClientHost; cdecl;
var Owner:TRNLClientHost;
    Address:TRNLAddress;
    Verify:TRNLDTLSVerification;
    Name:TRNLRawByteString;
begin
 result:=nil;
 try
  if (aChannels=0) or (aChannels>RNL_MAXIMUM_PEER_CHANNELS) or (aTransport<RNL_C_TURN_UDP) or
     (aTransport>RNL_C_TURN_TLS) or (not assigned(aServer)) or (aPort=0) or (aPort>65535) or
     (not assigned(aUser)) or not assigned(aPassword) then begin
   ClientError('Invalid TURN transport, channels, endpoint or credentials');
   exit;
  end;
  if aTransport>=RNL_C_TURN_DTLS then begin
   if (not assigned(aPin)) or (aPinSize<>TRNLDTLSVerification.FingerprintSize) then begin
    ClientError('Secure TURN requires a 32-byte certificate fingerprint');
    exit;
   end;
   Verify.InitializeFingerprints;
   Verify.AddFingerprint(aPin^);
  end else if assigned(aPin) or (aPinSize<>0) then begin
   ClientError('A certificate pin requires TLS or DTLS');
   exit;
  end;

  // The host binds only in the address family of the selected relay.
  Owner:=TRNLClientHost.Create(aChannels,aTransport,'',false);
  try
   Name:=TRNLRawByteString(aServer);
   Address:=RNL_ADDRESS_EMPTY;
   if not Owner.fUDP.AddressSetHost(Address,Name) then begin
    ClientError('Cannot resolve the TURN server');
    exit;
   end;
   Address.Port:=aPort;
   Owner.fRelayFamily:=Address.GetAddressFamily;
   Owner.fRelay:=TRNLTURNNetwork.Create(Owner.fInstance,Owner.fUDP,Address,TRNLRawByteString(aUser),
                                        TRNLRawByteString(aPassword));
   Owner.fRelay.RequireRelay:=true;
   case aTransport of
    RNL_C_TURN_TCP:begin
     Owner.fRelay.Transport:=RNL_TURN_TRANSPORT_KIND_TCP;
    end;
    RNL_C_TURN_DTLS:begin
     Owner.fRelay.Transport:=RNL_TURN_TRANSPORT_KIND_DTLS;
     Owner.fRelay.DTLSServerName:=Name;
     Owner.fRelay.DTLSVerification:=Verify;
    end;
    RNL_C_TURN_TLS:begin
     Owner.fRelay.Transport:=RNL_TURN_TRANSPORT_KIND_TLS;
     Owner.fRelay.TLSServerName:=Name;
     Owner.fRelay.TLSVerification:=Verify;
    end;
   end;

   // The public handle is returned only after all borrowed resources have owners.
   Owner.fNetwork:=Owner.fRelay;
   Owner.fHost:=TRNLHost.Create(Owner.fInstance,Owner.fNetwork);
   Owner.fHost.MaximumCountChannels:=aChannels;
   result:=Owner;
   Owner:=nil;
  finally
   Owner.Free;
  end;
 except
  ClientException;
  result:=nil;
 end;
end;

// The caller releases the handle exactly once.
function rnl_host_destroy(aHost:TRNLClientHost):TRNLInt32; cdecl;
begin
 try
  aHost.Free;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Channel layouts must agree between hosts.
function rnl_host_channel(aHost:TRNLClientHost;aChannel,aKind:TRNLUInt32):TRNLInt32; cdecl;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and (not aHost.fStarted) and (aChannel<aHost.fHost.MaximumCountChannels) and
     (aKind<=TRNLUInt32(High(TRNLPeerChannelType))) then begin
   aHost.fHost.ChannelTypes[aChannel]:=TRNLPeerChannelType(aKind);
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Expected an unstarted host, a configured channel and a valid channel kind');
  end;
 except
  result:=ClientException;
 end;
end;

// Each policy is independently selectable before binding.
function rnl_host_modes(aHost:TRNLClientHost;aBinding,aDatagrams,aSequenced,aCongestion:TRNLUInt32):TRNLInt32; cdecl;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and (not aHost.fStarted) and (aBinding<=2) and (aDatagrams<=2) and
     (aSequenced<=2) and (aCongestion<=1) then begin
   aHost.fHost.TranscriptBindingMode:=TRNLProtocolTranscriptBindingMode(aBinding);
   aHost.fHost.DatagramAckMode:=TRNLProtocolExtensionMode(aDatagrams);
   aHost.fHost.ReliableSequencedMode:=TRNLProtocolExtensionMode(aSequenced);
   aHost.fHost.CongestionControl:=aCongestion<>0;
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Expected an unstarted host, modes 0 to 2 and a congestion flag of 0 or 1');
  end;
 except
  result:=ClientException;
 end;
end;

// Callers start with the actual Pascal defaults, including the complete channel table.
function rnl_host_get_config(aHost:TRNLClientHost;aConfig:PRNLHostConfig;aCapacity:TRNLUInt32):TRNLInt32; cdecl;
var Host:TRNLHost;
    Index:TRNLSizeInt;
begin
 try
  if (not assigned(aHost)) or (not assigned(aConfig)) or (aCapacity<SizeOf(TRNLHostConfig)) then begin
   result:=ClientError('Expected a host and a full configuration buffer');
   exit;
  end;
  Host:=aHost.fHost;
  aConfig^.ProtocolID:=Host.ProtocolID;
  aConfig^.MaxPeers:=Host.MaximumCountPeers;
  aConfig^.Channels:=Host.MaximumCountChannels;
  aConfig^.AllowIncoming:=ord(Host.AllowIncomingConnections);
  aConfig^.Interruptible:=ord(Host.Interruptible);

  // Bandwidth limits use bits per second. Buffer and message sizes use bytes.
  aConfig^.IncomingBPS:=Host.IncomingBandwidthLimit;
  aConfig^.OutgoingBPS:=Host.OutgoingBandwidthLimit;
  aConfig^.ReceiveBuffer:=Host.ReceiveBufferSize;
  aConfig^.SendBuffer:=Host.SendBufferSize;
  aConfig^.MTU:=Host.MTU;
  aConfig^.AllowFragmentation:=ord(Host.MTUDoFragment);
  aConfig^.MaxMessageSize:=Host.MaximumMessageSize;
  if Host.Compressor is TRNLCompressorDeflate then begin
   aConfig^.Compression:=1;
  end else if Host.Compressor is TRNLCompressorLZBRRC then begin
   aConfig^.Compression:=2;
  end else if Host.Compressor is TRNLCompressorBRRC then begin
   aConfig^.Compression:=3;
  end else begin
   aConfig^.Compression:=0;
  end;

  // Window sizes reflect the effective values after normalization by the host.
  aConfig^.ReliableWindow:=Host.ReliableChannelBlockPacketWindowSize;
  aConfig^.SequenceWindow:=Host.EncryptedPacketSequenceWindowSize;
  aConfig^.KeepAliveWindow:=Host.KeepAliveWindowSize;
  aConfig^.ReliableAttempts:=Host.MaximumReliableBlockPacketSendAttempts;
  aConfig^.UnreliableAgeMS:=Host.MaximumOutgoingUnreliableMessageAge;
  aConfig^.UnreliableDispatchLimit:=Host.MaximumUnreliableBlockPacketsPerDispatch;
  aConfig^.CongestionControl:=ord(Host.CongestionControl);
  aConfig^.Binding:=ord(Host.TranscriptBindingMode);
  aConfig^.DatagramAcks:=ord(Host.DatagramAckMode);
  aConfig^.ReliableSequenced:=ord(Host.ReliableSequencedMode);
  aConfig^.RequireCertificate:=ord(Host.RequireCertificate);
  aConfig^.CurrentTimeMinutes:=Host.CurrentTimeMinutes;

  // Timers are durations in milliseconds, except the retransmission attempt limits.
  aConfig^.TimeoutMS:=TRNLUInt64(Host.ConnectionTimeout);
  aConfig^.PingMS:=TRNLUInt64(Host.PingInterval);
  aConfig^.PingResendMS:=TRNLUInt64(Host.PingResendTimeout);
  aConfig^.DefaultRTTMS:=Host.DefaultRoundTripTime;
  aConfig^.ConnectMS:=Host.PendingConnectionTimeout;
  aConfig^.ConnectSendMS:=Host.PendingConnectionSendTimeout;
  aConfig^.SaltMS:=Host.PendingConnectionSaltTimeout;
  aConfig^.ShortTermKeyMS:=Host.PendingConnectionShortTermKeyPairTimeout;
  aConfig^.ChallengeMS:=Host.PendingConnectionChallengeTimeout;
  aConfig^.NonceMS:=Host.PendingConnectionNonceTimeout;
  aConfig^.DisconnectMS:=Host.PendingDisconnectionTimeout;
  aConfig^.DisconnectSendMS:=Host.PendingDisconnectionSendTimeout;
  aConfig^.BandwidthSendMS:=Host.PendingSendNewBandwidthLimitsSendTimeout;
  aConfig^.FallbackMS:=Host.PendingConnectionProtocolFallbackTimeout;
  aConfig^.MinRTOMS:=Host.MinimumRetransmissionTimeout;
  aConfig^.MaxRTOMS:=Host.MaximumRetransmissionTimeout;
  aConfig^.MinRTOLimit:=Host.MinimumRetransmissionTimeoutLimit;
  aConfig^.MaxRTOLimit:=Host.MaximumRetransmissionTimeoutLimit;

  // Candidate selection and both connection rate limiters have independent settings.
  aConfig^.CandidatesPerRound:=Host.MaximumCandidatesPerHandshakeRound;
  aConfig^.STUNAttempts:=Host.CountSTUNQueryAttempts;
  aConfig^.STUNTimeoutMS:=Host.STUNQueryTimeout;
  aConfig^.HostBurst:=Host.RateLimiterHostAddressBurst;
  aConfig^.HostPeriodMS:=Host.RateLimiterHostAddressPeriod;
  aConfig^.RelayPerPort:=ord(Host.RelayRateLimiterPerPort);
  aConfig^.RelayBurst:=Host.RateLimiterRelayAddressBurst;
  aConfig^.RelayPeriodMS:=Host.RateLimiterRelayAddressPeriod;
  for Index:=0 to high(aConfig^.Kinds) do begin
   aConfig^.Kinds[Index]:=ord(Host.ChannelTypes[Index]);
  end;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// All inputs are validated before the first change. The same ranges apply on Win32 and Win64.
function ValidateConfig(const aConfig:TRNLHostConfig):TRNLInt32;
var Index:TRNLSizeInt;
begin
 if (aConfig.MaxPeers=0) or (aConfig.MaxPeers>65535) or
    (aConfig.Channels=0) or (aConfig.Channels>RNL_MAXIMUM_PEER_CHANNELS) then begin
  result:=ClientError('Expected 1 to 65535 peers and 1 to 32 channels');
  exit;
 end;
 for Index:=0 to high(aConfig.Kinds) do begin
  if aConfig.Kinds[Index]>TRNLUInt32(high(TRNLPeerChannelType)) then begin
   result:=ClientError('Unknown channel kind');
   exit;
  end;
 end;

 // Flags and modes are integers in the ABI and booleans or enumerations in Pascal.
 if (aConfig.AllowIncoming>1) or (aConfig.Interruptible>1) or (aConfig.AllowFragmentation>1) or
    (aConfig.CongestionControl>1) or (aConfig.RequireCertificate>1) or (aConfig.RelayPerPort>1) or
    (aConfig.Binding>2) or (aConfig.DatagramAcks>2) or (aConfig.ReliableSequenced>2) or
    (aConfig.Compression>3) then begin
  result:=ClientError('Unknown host flag, protocol mode or compressor');
  exit;
 end;
 if (aConfig.MTU<>0) and ((aConfig.MTU<RNL_MINIMUM_MTU) or (aConfig.MTU>RNL_MAXIMUM_MTU)) then begin
  result:=ClientError('MTU must be zero or between 576 and 4096');
  exit;
 end;

 // Socket buffers and native signed counts must be representable by the underlying APIs.
 if (aConfig.ReceiveBuffer>$7fffffff) or (aConfig.SendBuffer>$7fffffff) or
    (aConfig.MaxMessageSize=0) or (aConfig.MaxMessageSize>$7fffffff) or
    (aConfig.ReliableWindow=0) or (aConfig.ReliableWindow>65536) or (aConfig.SequenceWindow>65536) or
    (aConfig.KeepAliveWindow>256) or (aConfig.CandidatesPerRound>$7fffffff) or
    (aConfig.STUNAttempts>$7fffffff) then begin
  result:=ClientError('Invalid socket buffer, message size, window size or candidate limit');
  exit;
 end;
 if (aConfig.MinRTOMS>aConfig.MaxRTOMS) or (aConfig.MinRTOLimit>aConfig.MaxRTOLimit) or
    (aConfig.MinRTOMS=0) or (aConfig.MinRTOLimit=0) or (aConfig.HostPeriodMS=0) or
    (aConfig.RelayPeriodMS=0) then begin
  result:=ClientError('Invalid retransmission range or rate limiter period');
  exit;
 end;
 result:=RNL_C_OK;
end;

// All settings except live bandwidth and per-peer controls are installed before the first bind.
function rnl_host_configure(aHost:TRNLClientHost;aConfig:PRNLHostConfig;aSize:TRNLUInt32):TRNLInt32; cdecl;
var Host:TRNLHost;
    Index:TRNLSizeInt;
    Compressor:TRNLCompressor;
begin
 try
  if (not assigned(aHost)) or aHost.fStarted or (not assigned(aConfig)) or (aSize<>SizeOf(TRNLHostConfig)) then begin
   result:=ClientError('Expected an unstarted host and the exact host configuration size');
   exit;
  end;
  result:=ValidateConfig(aConfig^);
  if result<>RNL_C_OK then begin
   exit;
  end;
  Host:=aHost.fHost;

  // The host owns the selected codec until reconfiguration or destruction.
  Compressor:=nil;
  try
   case aConfig^.Compression of
    1:begin
     Compressor:=TRNLCompressorDeflate.Create;
    end;
    2:begin
     Compressor:=TRNLCompressorLZBRRC.Create;
    end;
    3:begin
     Compressor:=TRNLCompressorBRRC.Create;
    end;
   end;
   Host.Interruptible:=aConfig^.Interruptible<>0;
   Host.Compressor.Free;
   Host.Compressor:=Compressor;
   Compressor:=nil;
  finally
   Compressor.Free;
  end;

  // The wire layout and the channel table belong to this host.
  Host.ProtocolID:=aConfig^.ProtocolID;
  Host.MaximumCountPeers:=aConfig^.MaxPeers;
  Host.MaximumCountChannels:=aConfig^.Channels;
  for Index:=0 to high(aConfig^.Kinds) do begin
   Host.ChannelTypes[Index]:=TRNLPeerChannelType(aConfig^.Kinds[Index]);
  end;
  Host.AllowIncomingConnections:=aConfig^.AllowIncoming<>0;
  Host.TranscriptBindingMode:=TRNLProtocolTranscriptBindingMode(aConfig^.Binding);
  Host.DatagramAckMode:=TRNLProtocolExtensionMode(aConfig^.DatagramAcks);
  Host.ReliableSequencedMode:=TRNLProtocolExtensionMode(aConfig^.ReliableSequenced);
  Host.RequireCertificate:=aConfig^.RequireCertificate<>0;
  Host.CurrentTimeMinutes:=aConfig^.CurrentTimeMinutes;

  // Window setters round up to powers of two in RNL.
  Host.IncomingBandwidthLimit:=aConfig^.IncomingBPS;
  Host.OutgoingBandwidthLimit:=aConfig^.OutgoingBPS;
  Host.ReceiveBufferSize:=aConfig^.ReceiveBuffer;
  Host.SendBufferSize:=aConfig^.SendBuffer;
  Host.MTU:=aConfig^.MTU;
  Host.MTUDoFragment:=aConfig^.AllowFragmentation<>0;
  Host.MaximumMessageSize:=aConfig^.MaxMessageSize;
  Host.ReliableChannelBlockPacketWindowSize:=aConfig^.ReliableWindow;
  Host.EncryptedPacketSequenceWindowSize:=aConfig^.SequenceWindow;
  Host.KeepAliveWindowSize:=aConfig^.KeepAliveWindow;
  Host.MaximumReliableBlockPacketSendAttempts:=aConfig^.ReliableAttempts;
  Host.MaximumOutgoingUnreliableMessageAge:=aConfig^.UnreliableAgeMS;
  Host.MaximumUnreliableBlockPacketsPerDispatch:=aConfig^.UnreliableDispatchLimit;
  Host.CongestionControl:=aConfig^.CongestionControl<>0;

  // The timeout setters also implement the existing zero-to-default behavior.
  Host.ConnectionTimeout:=TRNLUInt64(aConfig^.TimeoutMS);
  Host.PingInterval:=TRNLUInt64(aConfig^.PingMS);
  Host.PingResendTimeout:=TRNLUInt64(aConfig^.PingResendMS);
  Host.DefaultRoundTripTime:=aConfig^.DefaultRTTMS;
  Host.PendingConnectionTimeout:=aConfig^.ConnectMS;
  Host.PendingConnectionSendTimeout:=aConfig^.ConnectSendMS;
  Host.PendingConnectionSaltTimeout:=aConfig^.SaltMS;
  Host.PendingConnectionShortTermKeyPairTimeout:=aConfig^.ShortTermKeyMS;
  Host.PendingConnectionChallengeTimeout:=aConfig^.ChallengeMS;
  Host.PendingConnectionNonceTimeout:=aConfig^.NonceMS;
  Host.PendingDisconnectionTimeout:=aConfig^.DisconnectMS;
  Host.PendingDisconnectionSendTimeout:=aConfig^.DisconnectSendMS;
  Host.PendingSendNewBandwidthLimitsSendTimeout:=aConfig^.BandwidthSendMS;
  Host.PendingConnectionProtocolFallbackTimeout:=aConfig^.FallbackMS;
  Host.MinimumRetransmissionTimeout:=aConfig^.MinRTOMS;
  Host.MaximumRetransmissionTimeout:=aConfig^.MaxRTOMS;
  Host.MinimumRetransmissionTimeoutLimit:=aConfig^.MinRTOLimit;
  Host.MaximumRetransmissionTimeoutLimit:=aConfig^.MaxRTOLimit;

  // Candidate and relay settings are independent of the selected transport.
  Host.MaximumCandidatesPerHandshakeRound:=aConfig^.CandidatesPerRound;
  Host.CountSTUNQueryAttempts:=aConfig^.STUNAttempts;
  Host.STUNQueryTimeout:=aConfig^.STUNTimeoutMS;
  Host.RateLimiterHostAddressBurst:=aConfig^.HostBurst;
  Host.RateLimiterHostAddressPeriod:=aConfig^.HostPeriodMS;
  Host.RelayRateLimiterPerPort:=aConfig^.RelayPerPort<>0;
  Host.RateLimiterRelayAddressBurst:=aConfig^.RelayBurst;
  Host.RateLimiterRelayAddressPeriod:=aConfig^.RelayPeriodMS;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Explicit local addresses restrict the bind set. The host supplies any omitted port.
function rnl_host_add_address(aHost:TRNLClientHost;aName:PAnsiChar;aPort,aFamily:TRNLUInt32):TRNLInt32; cdecl;
var Address:TRNLAddress;
    Family:TRNLAddressFamily;
begin
 try
  if (not assigned(aHost)) or aHost.fStarted or (not assigned(aName)) or (aPort>65535) or
     ((aFamily<>4) and (aFamily<>6)) then begin
   result:=ClientError('Expected an unstarted host, a local address, port and family 4 or 6');
   exit;
  end;
  if aFamily=4 then begin
   Family:=RNL_IPV4;
  end else begin
   Family:=RNL_IPV6;
  end;

  // A resolver may return a numeric literal even when it belongs to a different family.
  Address:=RNL_ADDRESS_EMPTY;
  if (not aHost.fNetwork.AddressSetHost(Address,TRNLRawByteString(aName),Family)) or
     (Address.GetAddressFamily<>Family) then begin
   result:=ClientError('Cannot resolve local address for the requested family');
   exit;
  end;
  Address.Port:=aPort;
  aHost.fHost.AddLocalAddress(Address);
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Relay hosts receive their own connection rate limits.
function rnl_host_add_relay(aHost:TRNLClientHost;aName:PAnsiChar):TRNLInt32; cdecl;
var Address:TRNLAddress;
begin
 try
  Address:=RNL_ADDRESS_EMPTY;
  if (not assigned(aHost)) or aHost.fStarted or (not assigned(aName)) or
     not aHost.fNetwork.AddressSetHost(Address,TRNLRawByteString(aName)) then begin
   result:=ClientError('Expected an unstarted host and a resolvable relay');
   exit;
  end;
  aHost.fHost.AddRelayHostAddress(Address.Host);
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Live limits use the same host setters that notify connected peers.
function rnl_host_bandwidth(aHost:TRNLClientHost;aIncoming,aOutgoing:TRNLUInt32):TRNLInt32; cdecl;
begin
 try
  if not assigned(aHost) then begin
   result:=ClientError('Missing host for bandwidth limits');
   exit;
  end;
  aHost.fHost.IncomingBandwidthLimit:=aIncoming;
  aHost.fHost.OutgoingBandwidthLimit:=aOutgoing;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// A nonblocking service iteration leaves queued events for the next poll.
function rnl_host_flush(aHost:TRNLClientHost):TRNLInt32; cdecl;
begin
 try
  if assigned(aHost) and aHost.fStarted and aHost.fHost.Flush then begin
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Host has not started or failed to flush');
  end;
 except
  result:=ClientException;
 end;
end;

// The owner keeps the host alive until the interrupting thread has returned.
function rnl_host_interrupt(aHost:TRNLClientHost):TRNLInt32; cdecl;
begin
 try
  if assigned(aHost) and aHost.fStarted and aHost.fHost.Interruptible then begin
   aHost.fHost.Interrupt;
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Expected a started host with interrupts enabled');
  end;
 except
  result:=ClientException;
 end;
end;

// The public half of the Ed25519 identity always derives from the supplied seed.
function rnl_host_identity(aHost:TRNLClientHost;aSeed:TRNLPointer;aSize:TRNLUInt32):TRNLInt32; cdecl;
var PublicKey:TRNLKey;
begin
 try
  if (not assigned(aHost)) or aHost.fStarted or (not assigned(aSeed)) or (aSize<>SizeOf(TRNLKey)) then begin
   result:=ClientError('Expected an unstarted host and a 32-byte Ed25519 seed');
   exit;
  end;
  TRNLED25519.DerivePublicKey(PublicKey,aSeed^);
  aHost.fHost.LongTermPrivateKey:=PRNLKey(aSeed)^;
  aHost.fHost.LongTermPublicKey:=PublicKey;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Only the public key is exported to a caller-owned buffer.
function rnl_host_public_key(aHost:TRNLClientHost;aKey:TRNLPointer;aCapacity:TRNLUInt32):TRNLInt32; cdecl;
begin
 try
  if (not assigned(aHost)) or (not assigned(aKey)) or (aCapacity<SizeOf(TRNLKey)) then begin
   result:=ClientError('Expected a host and a 32-byte public key buffer');
   exit;
  end;
  PRNLKey(aKey)^:=aHost.fHost.LongTermPublicKey;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// The native RNL certificate is a fixed-size record independent of the TLS certificate chain.
function rnl_host_certificate(aHost:TRNLClientHost;aCertificate:PRNLCertificate;aSize:TRNLUInt32):TRNLInt32; cdecl;
begin
 try
  if (not assigned(aHost)) or aHost.fStarted or (not assigned(aCertificate)) or
     (aSize<>SizeOf(TRNLCertificate)) then begin
   result:=ClientError('Expected an unstarted host and a 104-byte RNL certificate');
   exit;
  end;
  aHost.fHost.SetCertificate(aCertificate^);
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Each authority is an Ed25519 verification key for the native handshake.
function rnl_host_add_authority(aHost:TRNLClientHost;aKey:PRNLKey;aSize:TRNLUInt32):TRNLInt32; cdecl;
begin
 try
  if (not assigned(aHost)) or aHost.fStarted or (not assigned(aKey)) or (aSize<>SizeOf(TRNLKey)) then begin
   result:=ClientError('Expected an unstarted host and a 32-byte authority key');
   exit;
  end;
  aHost.fHost.AddCertificateAuthorityPublicKey(aKey^);
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// An enabled token check always has a synchronous decision handler.
function rnl_host_validator(aHost:TRNLClientHost;aKind:TRNLUInt32;aValidator:TRNLClientValidator;
                            aContext:TRNLPointer):TRNLInt32; cdecl;
begin
 try
  if (not assigned(aHost)) or aHost.fStarted or (aKind>1) then begin
   result:=ClientError('Expected an unstarted host and a known token kind');
   exit;
  end;

  // Each validator has an independent caller-owned context.
  if aKind=0 then begin
   aHost.fConnectionValidator:=aValidator;
   aHost.fConnectionContext:=aContext;
   aHost.fHost.OnPeerCheckConnectionToken:=aHost.CheckConnection;
   aHost.fHost.CheckConnectionTokens:=assigned(aValidator);
  end else begin
   aHost.fAuthenticationValidator:=aValidator;
   aHost.fAuthenticationContext:=aContext;
   aHost.fHost.OnPeerCheckAuthenticationToken:=aHost.CheckAuthentication;
   aHost.fHost.CheckAuthenticationTokens:=assigned(aValidator);
  end;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Long-running servers can refresh the trusted certificate clock without rebinding.
function rnl_host_time(aHost:TRNLClientHost;aUnixSeconds:TRNLUInt64):TRNLInt32; cdecl;
begin
 try
  if (not assigned(aHost)) or
     (aUnixSeconds>RNL_CERTIFICATE_EPOCH_UNIX_SECONDS+(TRNLUInt64(high(TRNLUInt32))*60)+59) then begin
   result:=ClientError('Expected a host and a representable certificate clock');
   exit;
  end;
  aHost.fHost.CurrentTimeMinutes:=TRNLCertificateUtils.MinutesFromUnixTime(aUnixSeconds);
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// The address family is 4, 6 or zero for dual stack.
function rnl_host_start(aHost:TRNLClientHost;aPort,aFamily:TRNLUInt32):TRNLInt32; cdecl;
var Mode:TRNLHostAddressFamilyWorkMode;
begin
 result:=RNL_C_ERROR;
 try
  if (not assigned(aHost)) or aHost.fStarted or (aPort>65535) then begin
   result:=ClientError('Expected an unstarted host and port 0 to 65535');
   exit;
  end;
  case aFamily of
   0:begin
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_AND_IPV6;
   end;
   4:begin
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY;
   end;
   6:begin
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV6_ONLY;
   end;
   else begin
    result:=ClientError('Address family must be 0, 4 or 6');
    exit;
   end;
  end;

  // A Steam-only host uses virtual IPv6 addresses. Composite can share an IPv4 port too.
  if assigned(aHost.fSteam) then begin
   if (aFamily=4) and not assigned(aHost.fComposite) then begin
    result:=ClientError('Steam-only hosts require family 0 or 6');
    exit;
   end;
   if aFamily=0 then begin
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_AUTOMATIC;
   end;
  end;
  if assigned(aHost.fRelay) then begin
   if aHost.fRelayFamily=RNL_IPV4 then begin
    if aFamily=6 then begin
     result:=ClientError('IPv4 relay cannot serve an IPv6-only host');
     exit;
    end;
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY;
   end else begin
    if aFamily=4 then begin
     result:=ClientError('IPv6 relay cannot serve an IPv4-only host');
     exit;
    end;
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV6_ONLY;
   end;
  end;

  // The host owns the sockets until destruction.
  aHost.fHost.Address.Host:=RNL_HOST_ANY;
  aHost.fHost.Address.Port:=TRNLUInt16(aPort);
  aHost.fHost.Start(Mode);
  aHost.fStarted:=true;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Connection establishment completes asynchronously through the event queue.
function rnl_connect_ex(aHost:TRNLClientHost;aName:PAnsiChar;aPort:TRNLUInt32;aData:TRNLUInt64;
                        aConnection:PRNLConnectionToken;aAuthentication:PRNLAuthenticationToken;
                        aPublicKey:PRNLKey;aSubject:PRNLCertificateSubject):TRNLInt32; cdecl;
var Address:TRNLAddress;
    Peer:TRNLPeer;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and aHost.fStarted and assigned(aName) and (aPort>0) and (aPort<=65535) and
     aHost.fNetwork.AddressSetHost(Address,TRNLRawByteString(aName)) then begin
   Address.Port:=TRNLUInt16(aPort);
   Peer:=aHost.fHost.Connect(Address,aHost.fHost.MaximumCountChannels,aData,aConnection,aAuthentication,
                             aPublicKey,aSubject);
   if assigned(Peer) then begin
    result:=Peer.LocalPeerID;
   end else begin
    result:=ClientError('Unable to allocate a peer for this connection');
   end;
  end else begin
   result:=ClientError('Expected a started host, a resolvable destination and port 1 to 65535');
  end;
 except
  result:=ClientException;
 end;
end;

// The original entry point leaves connection data and the optional credentials empty.
function rnl_connect(aHost:TRNLClientHost;aName:PAnsiChar;aPort:TRNLUInt32):TRNLInt32; cdecl;
begin
 result:=rnl_connect_ex(aHost,aName,aPort,0,nil,nil,nil,nil);
end;

// The caller drives callbacks only for a client initialized by this handle.
function rnl_steam_callbacks(aHost:TRNLClientHost):TRNLInt32; cdecl;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and assigned(aHost.fSteam) then begin
   aHost.fSteam.RunCallbacks;
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Steam callbacks require a Steam-enabled host');
  end;
 except
  result:=ClientException;
 end;
end;

// Zero identifies a host without a Steam client.
function rnl_steam_id(aHost:TRNLClientHost):TRNLUInt64; cdecl;
begin
 result:=0;
 try
  if assigned(aHost) and assigned(aHost.fSteam) then begin
   result:=aHost.fSteam.LocalSteamID;
  end;
 except
  ClientException;
  result:=0;
 end;
end;

// Both directions share the lobby's admission decision.
function rnl_steam_allow(aHost:TRNLClientHost;aID:TRNLUInt64;aAllow:TRNLUInt32):TRNLInt32; cdecl;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and assigned(aHost.fSteam) and (aID<>0) and (aAllow<=1) then begin
   if aAllow<>0 then begin
    aHost.fSteam.AllowPeer(aID);
   end else begin
    aHost.fSteam.RemovePeer(aID);
   end;
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Expected a Steam host, a nonzero SteamID and an admission flag of 0 or 1');
  end;
 except
  result:=ClientException;
 end;
end;

// A virtual destination never passes through DNS.
function rnl_connect_steam(aHost:TRNLClientHost;aID:TRNLUInt64;aPort:TRNLUInt32):TRNLInt32; cdecl;
var Peer:TRNLPeer;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and aHost.fStarted and assigned(aHost.fSteam) and (aID<>0) and
     (aPort>0) and (aPort<=65535) then begin
   Peer:=aHost.fHost.Connect(TRNLSteamNetwork.AddressFor(aID,aPort),aHost.fHost.MaximumCountChannels);
   if assigned(Peer) then begin
    result:=Peer.LocalPeerID;
   end else begin
    result:=ClientError('Unable to allocate a Steam peer');
   end;
  end else begin
   result:=ClientError('Expected a started Steam host, a nonzero SteamID and port 1 to 65535');
  end;
 except
  result:=ClientException;
 end;
end;

// A successful poll retains the received bytes until the next call on this host.
function rnl_poll(aHost:TRNLClientHost;aTimeout:TRNLUInt32;aEvent:PRNLClientEvent):TRNLInt32; cdecl;
begin
 result:=RNL_C_ERROR;
 try
  if (not assigned(aHost)) or (not aHost.fStarted) or (not assigned(aEvent)) then begin
   result:=ClientError('Polling requires a started host and an event buffer');
   exit;
  end;
  aHost.fEvent.Free;
  FillChar(aEvent^,SizeOf(TRNLClientEvent),#0);
  case aHost.fHost.Service(aHost.fEvent,aTimeout) of
   RNL_HOST_SERVICE_STATUS_ERROR:begin
    result:=ClientError('Host service failed');
    exit;
   end;
   RNL_HOST_SERVICE_STATUS_EVENT:begin
    if assigned(aHost.fEvent.Peer) then begin
     aEvent^.Peer:=aHost.fEvent.Peer.LocalPeerID;
    end;

    // ABI event codes are independent of Pascal enumeration ordinals.
    case aHost.fEvent.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_APPROVAL,
     RNL_HOST_EVENT_TYPE_PEER_CONNECT:begin
      aEvent^.Kind:=1;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      aEvent^.Kind:=2;
      aEvent^.Channel:=aHost.fEvent.Channel;
      aEvent^.Size:=aHost.fEvent.Message.DataLength;
     end;
     RNL_HOST_EVENT_TYPE_PEER_DISCONNECT:begin
      aEvent^.Kind:=3;
     end;
     RNL_HOST_EVENT_TYPE_PEER_DENIAL:begin
      aEvent^.Kind:=4;
     end;
     else begin
      aEvent^.Kind:=5;
     end;
    end;
    result:=1;
   end;
   else begin
    result:=0;
   end;
  end;
 except
  result:=ClientException;
 end;
end;

// The buffer is borrowed and never freed by the C caller.
function rnl_event_data(aHost:TRNLClientHost):TRNLPointer; cdecl;
begin
 result:=nil;
 try
  if assigned(aHost) and assigned(aHost.fEvent.Message) then begin
   result:=aHost.fEvent.Message.Data;
  end;
 except
  ClientException;
  result:=nil;
 end;
end;

// Two low bits indicate the negotiated transport extensions.
function rnl_peer_extensions(aHost:TRNLClientHost;aPeer:TRNLUInt32):TRNLInt32; cdecl;
var Peer:TRNLPeer;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) then begin
   Peer:=aHost.FindPeer(aPeer);
   if assigned(Peer) then begin
    result:=ord(Peer.DatagramAcks) or (ord(Peer.ReliableSequenced) shl 1);
   end;
  end;
  if result<0 then begin
   ClientError('Unknown peer');
  end;
 except
  result:=ClientException;
 end;
end;

// The explicit capacity prevents a newer library from overrunning an older caller's record.
function rnl_host_stats(aHost:TRNLClientHost;aStats:PRNLHostStats;aCapacity:TRNLUInt32):TRNLInt32; cdecl;
var Host:TRNLHost;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and aHost.fStarted and assigned(aStats) and (aCapacity>=SizeOf(TRNLHostStats)) then begin
   Host:=aHost.fHost;
   aStats^.ReceivedBytes:=Host.TotalReceivedData;
   aStats^.ReceivedPackets:=Host.TotalReceivedPackets;
   aStats^.SoftSendFailures:=Host.TotalSoftSendFailures;
   aStats^.DroppedMessages:=Host.TotalDroppedOutgoingMessages;
   aStats^.Peers:=Host.CountPeers;
   aStats^.Port:=Host.Address^.Port;
   aStats^.IncomingBPS:=Host.IncomingBandwidthRate;
   aStats^.OutgoingBPS:=Host.OutgoingBandwidthRate;
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Host statistics require a started host and a full snapshot buffer');
  end;
 except
  result:=ClientException;
 end;
end;

// The local ID is resolved on each call so no borrowed peer escapes the host.
function rnl_peer_stats(aHost:TRNLClientHost;aPeer:TRNLUInt32;aStats:PRNLPeerStats;
                        aCapacity:TRNLUInt32):TRNLInt32; cdecl;
var Peer:TRNLPeer;
begin
 result:=RNL_C_ERROR;
 try
  if (not assigned(aHost)) or (not assigned(aStats)) or (aCapacity<SizeOf(TRNLPeerStats)) then begin
   result:=ClientError('Expected a host and a full peer snapshot buffer');
   exit;
  end;
  Peer:=aHost.FindPeer(aPeer);
  if not assigned(Peer) then begin
   result:=ClientError('Unknown peer');
   exit;
  end;

  // Only a Steam-enabled network can attest to an identity in the virtual address range.
  aStats^.SteamID:=0;
  if assigned(aHost.fSteam) then begin
   aStats^.SteamID:=TRNLSteamNetwork.SteamIDOf(Peer.Address^);
  end;
  aStats^.Acknowledged:=Peer.AcknowledgedDatagrams;
  aStats^.Lost:=Peer.LostDatagrams;
  aStats^.MTU:=Peer.MTU;
  aStats^.MinimumRTT:=Peer.MinimumRoundTripTime;
  aStats^.QueueingDelay:=Peer.QueueingDelay;
  aStats^.DeliveryRate:=Peer.DeliveryRate;
  aStats^.IncomingBPS:=Peer.IncomingBandwidthRate;
  aStats^.OutgoingBPS:=Peer.OutgoingBandwidthRate;
  aStats^.CongestionRate:=Peer.CongestionControlRate;
  aStats^.Extensions:=ord(Peer.DatagramAcks) or (ord(Peer.ReliableSequenced) shl 1);
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Every channel operation validates the host-local ID and negotiated channel range.
function FindChannel(const aHost:TRNLClientHost;const aPeer,aChannel:TRNLUInt32):TRNLPeerChannel;
var Peer:TRNLPeer;
begin
 result:=nil;
 if assigned(aHost) then begin
  Peer:=aHost.FindPeer(aPeer);
  if assigned(Peer) and (aChannel<TRNLUInt32(Peer.CountChannels)) then begin
   result:=Peer.Channels[aChannel];
  end;
 end;
end;

// Local channel controls take effect on subsequent sends.
function rnl_channel_configure(aHost:TRNLClientHost;aPeer,aChannel,aPriority,aWeight,aMessages:TRNLUInt32;
                               aBytes:TRNLUInt64;aAge,aReplace:TRNLUInt32):TRNLInt32; cdecl;
var Channel:TRNLPeerChannel;
begin
 result:=RNL_C_ERROR;
 try
  Channel:=FindChannel(aHost,aPeer,aChannel);
  if assigned(Channel) and (aPriority<=65535) and (aWeight>0) and (aWeight<=65535) and
     (aMessages<=$7fffffff) and (aReplace<=1) then begin
   Channel.Priority:=aPriority;
   Channel.Weight:=aWeight;
   Channel.MaximumOutgoingMessages:=aMessages;
   Channel.MaximumOutgoingBytes:=aBytes;
   Channel.MaximumOutgoingUnreliableMessageAge:=aAge;
   Channel.ReplacePendingMessages:=aReplace<>0;
   result:=RNL_C_OK;
  end else begin
   result:=ClientError('Invalid peer, channel, priority, weight, queue limit or replacement flag');
  end;
 except
  result:=ClientException;
 end;
end;

// Accepted bytes have been copied before this call returns.
function rnl_send(aHost:TRNLClientHost;aPeer,aChannel:TRNLUInt32;aData:TRNLPointer;aSize:TRNLUInt32):TRNLInt32; cdecl;
var Channel:TRNLPeerChannel;
begin
 result:=RNL_C_ERROR;
 try
  Channel:=FindChannel(aHost,aPeer,aChannel);
  if assigned(Channel) and assigned(aData) and (aSize>0) then begin
   if Channel.TrySendMessageData(aData,aSize) then begin
    result:=RNL_C_OK;
   end else begin
    ClientError('Queue or message size limit exceeded');
    result:=RNL_C_REJECTED;
   end;
  end else begin
   result:=ClientError('Sending requires an active channel and a nonempty payload');
  end;
 except
  result:=ClientException;
 end;
end;

// A delayed disconnect drains pending data first.
function rnl_disconnect(aHost:TRNLClientHost;aPeer,aDelayed:TRNLUInt32):TRNLInt32; cdecl;
var Peer:TRNLPeer;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and (aDelayed<=1) then begin
   Peer:=aHost.FindPeer(aPeer);
   if assigned(Peer) then begin
    Peer.Disconnect(0,aDelayed<>0);
    result:=RNL_C_OK;
   end;
  end;
  if result<0 then begin
   ClientError('Expected an active peer and a delay flag of 0 or 1');
  end;
 except
  result:=ClientException;
 end;
end;

// The event and payload remain borrowed during this synchronous callback.
function rnl_dispatch(aHost:TRNLClientHost;aTimeout:TRNLUInt32;aHandler:TRNLClientHandler;
                      aContext:TRNLPointer):TRNLInt32; cdecl;
var Event:TRNLClientEvent;
begin
 try
  if not assigned(aHandler) then begin
   result:=ClientError('Missing event handler');
   exit;
  end;
  result:=rnl_poll(aHost,aTimeout,@Event);
  if result=1 then begin
   aHandler(aContext,@Event,rnl_event_data(aHost));
  end;
 except
  result:=ClientException;
 end;
end;

// Up to 65535 peers can share a 32-bit weight total without overflow.
function rnl_peer_weight(aHost:TRNLClientHost;aPeer,aWeight:TRNLUInt32):TRNLInt32; cdecl;
var Peer:TRNLPeer;
begin
 try
  if assigned(aHost) and (aWeight>0) and (aWeight<=65535) then begin
   Peer:=aHost.FindPeer(aPeer);
   if assigned(Peer) then begin
    Peer.BandwidthWeight:=aWeight;
    result:=RNL_C_OK;
    exit;
   end;
  end;
  result:=ClientError('Expected an active peer and a weight of 1 to 65535');
 except
  result:=ClientException;
 end;
end;

// A snapshot reports negotiated delivery and the effective age after host inheritance.
function rnl_channel_stats(aHost:TRNLClientHost;aPeer,aChannel:TRNLUInt32;aStats:PRNLChannelStats;
                           aCapacity:TRNLUInt32):TRNLInt32; cdecl;
var Peer:TRNLPeer;
    Channel:TRNLPeerChannel;
begin
 try
  Channel:=FindChannel(aHost,aPeer,aChannel);
  if (not assigned(Channel)) or (not assigned(aStats)) or (aCapacity<SizeOf(TRNLChannelStats)) then begin
   result:=ClientError('Expected an active channel and a full channel snapshot buffer');
   exit;
  end;
  Peer:=aHost.FindPeer(aPeer);
  aStats^.Kind:=ord(aHost.fHost.ChannelTypes[aChannel]);
  if (aStats^.Kind=TRNLUInt32(RNL_PEER_RELIABLE_SEQUENCED_CHANNEL)) and not Peer.ReliableSequenced then begin
   aStats^.Kind:=ord(RNL_PEER_RELIABLE_ORDERED_CHANNEL);
  end;

  // The pending counts include paced and fragmented messages.
  aStats^.MaxBytes:=Channel.MaximumOutgoingBytes;
  aStats^.PendingBytes:=Channel.PendingBytes;
  aStats^.Rejected:=Channel.RejectedMessages;
  aStats^.Replaced:=Channel.ReplacedMessages;
  aStats^.Priority:=Channel.Priority;
  aStats^.Weight:=Channel.Weight;
  aStats^.MaxMessages:=Channel.MaximumOutgoingMessages;
  aStats^.PendingMessages:=Channel.PendingMessages;
  aStats^.EffectiveAgeMS:=Channel.MaximumOutgoingUnreliableMessageAge;
  aStats^.Replace:=ord(Channel.ReplacePendingMessages);
  aStats^.MaxUnfragmented:=Channel.MaximumUnfragmentedMessageSize;
  aStats^.PeerWeight:=Peer.BandwidthWeight;
  aStats^.PendingOutgoing:=Channel.CountPendingOutgoing;
  result:=RNL_C_OK;
 except
  result:=ClientException;
 end;
end;

// Slices are checked before allocation and copied directly into a single owned RNL message.
function rnl_sendv(aHost:TRNLClientHost;aPeer,aChannel:TRNLUInt32;aBuffers:PRNLClientBuffer;
                   aCount:TRNLUInt32):TRNLInt32; cdecl;
var Channel:TRNLPeerChannel;
    Buffer:PRNLClientBuffer;
    Message:TRNLMessage;
    Index,Offset:TRNLSizeInt;
    Total:TRNLUInt64;
begin
 try
  Channel:=FindChannel(aHost,aPeer,aChannel);
  if (not assigned(Channel)) or (not assigned(aBuffers)) or (aCount=0) or (aCount>65535) then begin
   result:=ClientError('Expected an active channel and 1 to 65535 buffers');
   exit;
  end;

  // The sum can exceed a 32-bit message length even on a 32-bit host.
  Total:=0;
  Buffer:=aBuffers;
  for Index:=1 to aCount do begin
   if (Buffer^.Size>0) and not assigned(Buffer^.Data) then begin
    result:=ClientError('Missing data for a nonempty buffer');
    exit;
   end;
   inc(Total,Buffer^.Size);
   inc(Buffer);
  end;
  if Total=0 then begin
   result:=ClientError('Empty message');
   exit;
  end;
  if (Total>aHost.fHost.MaximumMessageSize) or
     ((Channel.MaximumOutgoingBytes>0) and (Total>Channel.MaximumOutgoingBytes)) then begin
   ClientError('Message size limit exceeded');
   result:=RNL_C_REJECTED;
   exit;
  end;

  // The queue takes its own reference on success.
  Message:=TRNLMessage.CreateFromMemory(nil,TRNLUInt32(Total),[]);
  try
   Offset:=0;
   Buffer:=aBuffers;
   for Index:=1 to aCount do begin
    if Buffer^.Size>0 then begin
     Move(Buffer^.Data^,PRNLUInt8Array(Message.Data)^[Offset],Buffer^.Size);
     inc(Offset,Buffer^.Size);
    end;
    inc(Buffer);
   end;
   if Channel.TrySendMessage(Message) then begin
    result:=RNL_C_OK;
   end else begin
    ClientError('Queue or message size limit exceeded');
    result:=RNL_C_REJECTED;
   end;
  finally
   Message.DecRef;
  end;
 except
  result:=ClientException;
 end;
end;

exports rnl_abi_version,
        rnl_last_error,
        rnl_host_get_config,
        rnl_host_configure,
        rnl_host_add_address,
        rnl_host_add_relay,
        rnl_host_bandwidth,
        rnl_host_flush,
        rnl_host_interrupt,
        rnl_host_identity,
        rnl_host_public_key,
        rnl_host_certificate,
        rnl_host_add_authority,
        rnl_host_time,
        rnl_host_validator,
        rnl_connect_ex,
        rnl_dispatch,
        rnl_peer_weight,
        rnl_channel_stats,
        rnl_sendv,
        rnl_host_create,
        rnl_host_create_ex,
        rnl_host_create_turn,
        rnl_host_stats,
        rnl_peer_stats,
        rnl_steam_callbacks,
        rnl_steam_id,
        rnl_steam_allow,
        rnl_connect_steam,
        rnl_host_destroy,
        rnl_host_channel,
        rnl_host_modes,
        rnl_host_start,
        rnl_connect,
        rnl_poll,
        rnl_event_data,
        rnl_peer_extensions,
        rnl_channel_configure,
        rnl_send,
        rnl_disconnect;

begin
end.
