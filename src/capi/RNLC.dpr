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

type // Caller-owned fixed-width result of a poll.
     TRNLClientEvent=packed record
      Kind,Peer,Channel,Size:TRNLUInt32;
     end;

     // The pointer is borrowed for the duration of a poll.
     PRNLClientEvent=^TRNLClientEvent;

     // One opaque handle owns all transport objects and the last delivered event.
     TRNLClientHost=class
      private
       fInstance:TRNLInstance;
       fNetwork:TRNLRealNetwork;
       fHost:TRNLHost;
       fEvent:TRNLHostEvent;
       fStarted:boolean;
       function FindPeer(const aID:TRNLUInt32):TRNLPeer;
      public
       constructor Create(const aChannels:TRNLUInt32);
       destructor Destroy; override;
     end;

// No sockets are bound before the caller finishes configuring the host.
constructor TRNLClientHost.Create(const aChannels:TRNLUInt32);
begin
 inherited Create;
 fEvent.Initialize;
 fInstance:=TRNLInstance.Create;
 fNetwork:=TRNLRealNetwork.Create(fInstance);
 fHost:=TRNLHost.Create(fInstance,fNetwork);
 fHost.MaximumCountChannels:=aChannels;
end;

// Event references must be released while their host still exists.
destructor TRNLClientHost.Destroy;
begin
 fEvent.Free;
 fHost.Free;
 fNetwork.Free;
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
   result:=TRNLClientHost.Create(aChannels);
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
