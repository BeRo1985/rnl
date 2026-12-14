// A two-process compatibility probe. One endpoint builds against an unmodified older RNL unit.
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
program RNLCompatibility;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$if defined(Windows) or defined(MSWINDOWS)}
 {$apptype console}
{$ifend}

uses {$ifdef unix}
      cthreads,
     {$endif}
     SysUtils,
     RNL;

// The newer endpoint offers both extensions. Each endpoint verifies two ordered messages and
// their echo, so a false positive handshake without a usable data channel fails as well.
function Run(const aServer,aBinding:boolean):boolean;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Host:TRNLHost;
    Address:TRNLAddress;
    Event:TRNLHostEvent;
    Deadline:TRNLTime;
    Received:TRNLSizeInt;
begin
 result:=false;
 Received:=0;
 Event.Initialize;
 Instance:=TRNLInstance.Create;
 try
  Network:=TRNLRealNetwork.Create(Instance);
  try
   Host:=TRNLHost.Create(Instance,Network);
   try
    // Each process has its own UDP port and binds only to loopback.
    Network.AddressSetHost(Address,'127.0.0.1');
    Address.Port:=18937;
    Host.Address.Host:=Address.Host;
    Host.Address.Port:=Address.Port+ord(not aServer);
    Host.MaximumCountChannels:=1;
    if aBinding then begin
     Host.TranscriptBindingMode:=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED;
    end;
{$ifdef RNL_LEGACY}
    Host.ChannelTypes[0]:=RNL_PEER_RELIABLE_ORDERED_CHANNEL;
{$else}
    Host.ChannelTypes[0]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
    Host.DatagramAckMode:=TRNLProtocolExtensionMode.Allowed;
    Host.ReliableSequencedMode:=TRNLProtocolExtensionMode.Allowed;
{$endif}
    Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
    if not aServer then begin
     Host.Connect(Address,1);
    end;

    // A reply in both directions proves that agreement survived authentication.
    Deadline:=Instance.Time+5000;
    while Instance.Time<Deadline do begin
     case Host.Service(Event,5) of
      RNL_HOST_SERVICE_STATUS_ERROR:begin
       exit;
      end;
      RNL_HOST_SERVICE_STATUS_EVENT:begin
       case Event.Type_ of
        RNL_HOST_EVENT_TYPE_PEER_CONNECT,
        RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
         if Event.Peer.TranscriptBinding<>aBinding then begin
          exit;
         end;
{$ifndef RNL_LEGACY}
         if Event.Peer.DatagramAcks or Event.Peer.ReliableSequenced then begin
          exit;
         end;
{$endif}
         if not aServer then begin
          Event.Peer.Channels[0].SendMessageRawByteString('one');
          Event.Peer.Channels[0].SendMessageRawByteString('two');
         end;
        end;
        RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
         if ((Received=0) and (Event.Message.AsRawByteString<>'one')) or
            ((Received=1) and (Event.Message.AsRawByteString<>'two')) then begin
          exit;
         end;
         if aServer then begin
          Event.Peer.Channels[0].SendMessage(Event.Message);
         end;
         inc(Received);
         if Received=2 then begin
          result:=Host.Flush;
          exit;
         end;
        end;
       end;
      end;
     end;
    end;
   finally
    Event.Free;
    Host.Free;
   end;
  finally
   Network.Free;
  end;
 finally
  Instance.Free;
 end;
end;

begin
 if not Run(ParamStr(1)='server',ParamStr(2)='binding') then begin
  halt(1);
 end;
end.
