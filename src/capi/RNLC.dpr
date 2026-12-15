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

type // Caller-owned fixed-width result of a poll.
     TRNLClientEvent=packed record
      Kind,Peer,Channel,Size:TRNLUInt32;
     end;

     // The pointer is borrowed for the duration of a poll.
     PRNLClientEvent=^TRNLClientEvent;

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
       function FindPeer(const aID:TRNLUInt32):TRNLPeer;
      public
       constructor Create(const aChannels,aTransport:TRNLUInt32;const aLibrary:TRNLString;
                          const aInitialize:boolean);
       destructor Destroy; override;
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
  end;
 except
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
  end;
 except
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
   exit;
  end;
  if aTransport>=RNL_C_TURN_DTLS then begin
   if (not assigned(aPin)) or (aPinSize<>TRNLDTLSVerification.FingerprintSize) then begin
    exit;
   end;
   Verify.InitializeFingerprints;
   Verify.AddFingerprint(aPin^);
  end else if assigned(aPin) or (aPinSize<>0) then begin
   exit;
  end;

  // The host binds only in the address family of the selected relay.
  Owner:=TRNLClientHost.Create(aChannels,aTransport,'',false);
  try
   Name:=TRNLRawByteString(aServer);
   Address:=RNL_ADDRESS_EMPTY;
   if not Owner.fUDP.AddressSetHost(Address,Name) then begin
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
  result:=RNL_C_ERROR;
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
  end;
 except
  result:=RNL_C_ERROR;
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
  end;
 except
  result:=RNL_C_ERROR;
 end;
end;

// The address family is 4, 6 or zero for dual stack.
function rnl_host_start(aHost:TRNLClientHost;aPort,aFamily:TRNLUInt32):TRNLInt32; cdecl;
var Mode:TRNLHostAddressFamilyWorkMode;
begin
 result:=RNL_C_ERROR;
 try
  if (not assigned(aHost)) or aHost.fStarted or (aPort>65535) then begin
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
    exit;
   end;
  end;

  // Virtual identities occupy the IPv6 slot. A TURN allocation belongs to one family.
  if assigned(aHost.fSteam) then begin
   if aFamily=4 then begin
    exit;
   end;
   if aFamily=0 then begin
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_AUTOMATIC;
   end;
  end;
  if assigned(aHost.fRelay) then begin
   if aHost.fRelayFamily=RNL_IPV4 then begin
    if aFamily=6 then begin
     exit;
    end;
    Mode:=RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY;
   end else begin
    if aFamily=4 then begin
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
  result:=RNL_C_ERROR;
 end;
end;

// Connection establishment completes asynchronously through the event queue.
function rnl_connect(aHost:TRNLClientHost;aName:PAnsiChar;aPort:TRNLUInt32):TRNLInt32; cdecl;
var Address:TRNLAddress;
    Peer:TRNLPeer;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and aHost.fStarted and assigned(aName) and (aPort>0) and (aPort<=65535) and
     aHost.fNetwork.AddressSetHost(Address,TRNLRawByteString(aName)) then begin
   Address.Port:=TRNLUInt16(aPort);
   Peer:=aHost.fHost.Connect(Address,aHost.fHost.MaximumCountChannels);
   if assigned(Peer) then begin
    result:=Peer.LocalPeerID;
   end;
  end;
 except
  result:=RNL_C_ERROR;
 end;
end;

// The caller drives callbacks only for a client initialized by this handle.
function rnl_steam_callbacks(aHost:TRNLClientHost):TRNLInt32; cdecl;
begin
 result:=RNL_C_ERROR;
 try
  if assigned(aHost) and assigned(aHost.fSteam) then begin
   aHost.fSteam.RunCallbacks;
   result:=RNL_C_OK;
  end;
 except
  result:=RNL_C_ERROR;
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
  end;
 except
  result:=RNL_C_ERROR;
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
   end;
  end;
 except
  result:=RNL_C_ERROR;
 end;
end;

// A successful poll retains the received bytes until the next call on this host.
function rnl_poll(aHost:TRNLClientHost;aTimeout:TRNLUInt32;aEvent:PRNLClientEvent):TRNLInt32; cdecl;
begin
 result:=RNL_C_ERROR;
 try
  if (not assigned(aHost)) or (not aHost.fStarted) or (not assigned(aEvent)) then begin
   exit;
  end;
  aHost.fEvent.Free;
  FillChar(aEvent^,SizeOf(TRNLClientEvent),#0);
  case aHost.fHost.Service(aHost.fEvent,aTimeout) of
   RNL_HOST_SERVICE_STATUS_ERROR:begin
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
  result:=RNL_C_ERROR;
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
 except
  result:=RNL_C_ERROR;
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
  end;
 except
  result:=RNL_C_ERROR;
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
   exit;
  end;
  Peer:=aHost.FindPeer(aPeer);
  if not assigned(Peer) then begin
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
  result:=RNL_C_ERROR;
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
  end;
 except
  result:=RNL_C_ERROR;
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
    result:=RNL_C_REJECTED;
   end;
  end;
 except
  result:=RNL_C_ERROR;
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
 except
  result:=RNL_C_ERROR;
 end;
end;

exports rnl_abi_version,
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
