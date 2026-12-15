// Independent relay interoperability test with a pinned TLS certificate and an ordinary UDP peer.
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
program RNLTurnTLS;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}

uses {$ifdef unix}
      cthreads,
     {$endif}
     Classes,
     SysUtils,
     Math,
     RNL;

type // Small stream chunks separate TLS record boundaries from the TURN frames.
     TRelayNetwork=class(TRNLRealNetwork)
      private
       fShortWrite,fWouldBlock,fShortRead:boolean;
      public
       function SendStream(const aSocket:TRNLSocket;const aData;const aDataLength:TRNLSizeInt):TRNLSizeInt; override;
       function ReceiveStream(const aSocket:TRNLSocket;out aData;const aDataLength:TRNLSizeInt):TRNLSizeInt; override;
     end;

// The first write after a partial send must leave the unsent suffix in the TLS queue.
function TRelayNetwork.SendStream(const aSocket:TRNLSocket;const aData;const aDataLength:TRNLSizeInt):TRNLSizeInt;
begin
 if fShortWrite and not fWouldBlock then begin
  fWouldBlock:=true;
  result:=0;
  exit;
 end;
 result:=inherited SendStream(aSocket,aData,Min(aDataLength,71));
 if (result>0) and (result<aDataLength) then begin
  fShortWrite:=true;
 end;
end;

// Neither the certificate flight nor a full echo fits in a single read.
function TRelayNetwork.ReceiveStream(const aSocket:TRNLSocket;out aData;const aDataLength:TRNLSizeInt):TRNLSizeInt;
begin
 result:=inherited ReceiveStream(aSocket,aData,Min(aDataLength,83));
 if (result>0) and (result<aDataLength) then begin
  fShortRead:=true;
 end;
end;

// A short odd-sized payload forces ChannelData padding on every exchange.
procedure Test(const aInstance:TRNLInstance;const aNetwork:TRelayNetwork;
               const aPin:TRNLDTLSVerification.TFingerprint;const aTrusted:boolean);
const PayloadSize=317;
type // The relay must preserve the UDP payload exactly.
     TPayload=array[0..PayloadSize-1] of TRNLUInt8;
var Relay:TRNLTURNNetwork;
    Server,Local,Relayed,Peer,Sender:TRNLAddress;
    Source,Destination:TRNLSocket;
    Verification:TRNLDTLSVerification;
    Data,Input:TPayload;
    Deadline,Next:TRNLTime;
    Received,Count:TRNLSizeInt;
begin
 Server:=RNL_ADDRESS_EMPTY;
 Server.Host:=RNL_HOST_IPV4_LOCALHOST;
 Server.Port:=StrToInt(ParamStr(1));
 Local:=Server;
 Local.Port:=0;
 Relay:=TRNLTURNNetwork.Create(aInstance,aNetwork,Server,'rnl','test-only');
 Source:=RNL_SOCKET_NULL;
 Destination:=RNL_SOCKET_NULL;
 try
  // The rejected connection must fail before the relay receives any credentials.
  Verification.InitializeFingerprints;
  Verification.AddFingerprint(aPin);
  Relay.Transport:=RNL_TURN_TRANSPORT_KIND_TLS;
  Relay.TLSServerName:='localhost';
  Relay.TLSVerification:=Verification;
  Relay.TLSTimeout:=3000;
  Source:=Relay.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
  if Relay.SocketBind(Source,@Local,RNL_IPV4)<>aTrusted then begin
   raise Exception.CreateFmt('Unexpected bind result. TLS failures %d, TURN error %d',
                             [Relay.TotalFailedTLSHandshakes,Relay.LastFailedAllocationErrorCode]);
  end;
  if not aTrusted then begin
   if (Relay.TotalFailedTLSHandshakes<>1) or (Relay.TotalAllocations<>0) then begin
    raise Exception.Create('Invalid certificate accepted');
   end;
   exit;
  end;

  // The peer echoes exclusively to the relay address. A direct UDP fallback fails the test.
  Destination:=aNetwork.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
  if not (Relay.GetRelayedAddress(Source,Relayed) and
          Relay.SocketSetOption(Source,RNL_SOCKET_OPTION_NONBLOCK,1) and
          aNetwork.SocketBind(Destination,@Local,RNL_IPV4) and
          aNetwork.SocketSetOption(Destination,RNL_SOCKET_OPTION_NONBLOCK,1) and
          aNetwork.SocketGetAddress(Destination,Peer,RNL_IPV4)) then begin
   raise Exception.Create('Missing relay or local peer');
  end;
  // The next partial write occurs in the allocation, after the handshake driver has left.
  aNetwork.fShortWrite:=false;
  aNetwork.fShortRead:=false;
  aNetwork.fWouldBlock:=false;
  FillChar(Data,SizeOf(TPayload),$5a);
  if Relay.Send(Source,@Server,Data,SizeOf(Data),RNL_IPV4)>=0 then begin
   raise Exception.Create('Direct datagram to the TLS relay');
  end;
  Deadline:=aInstance.Time+5000;
  Next:=aInstance.Time;
  Count:=0;
  repeat
   if aInstance.Time>=Next then begin
    Next:=aInstance.Time+10;
    Relay.Send(Source,@Peer,Data,SizeOf(Data),RNL_IPV4);
   end;
   Received:=aNetwork.Receive(Destination,@Sender,Input,SizeOf(Input),RNL_IPV4);
   if Received>0 then begin
    if (not Sender.Equals(Relayed)) or (Received<>PayloadSize) or not CompareMem(@Data,@Input,PayloadSize) then begin
     raise Exception.Create('Unexpected outbound frame');
    end;
    aNetwork.Send(Destination,@Sender,Input,Received,RNL_IPV4);
   end;

   // Both the indication path and subsequent channel traffic pass through the same stream.
   Received:=Relay.Receive(Source,@Sender,Input,SizeOf(Input),RNL_IPV4);
   if Received<0 then begin
    raise Exception.Create('TLS stream closed');
   end else if Received>0 then begin
    if (not Sender.Equals(Peer)) or (Received<>PayloadSize) or not CompareMem(@Data,@Input,PayloadSize) then begin
     raise Exception.Create('Unexpected return frame');
    end;
    inc(Count);
   end;
   Sleep(1);
  until (Count>=10) or (aInstance.Time>=Deadline);
  if (Count<10) or (Relay.TotalChannelDataSent=0) or (Relay.TotalChannelDataReceived=0) then begin
   raise Exception.Create('Missing ChannelData');
  end;
  if not (aNetwork.fShortWrite and aNetwork.fShortRead and aNetwork.fWouldBlock) then begin
   raise Exception.Create('Missing partial stream transfer');
  end;
 finally
  if Destination<>RNL_SOCKET_NULL then begin
   aNetwork.SocketDestroy(Destination);
  end;
  if Source<>RNL_SOCKET_NULL then begin
   Relay.SocketDestroy(Source);
  end;
  Relay.Free;
 end;
end;

// An independently generated DER certificate supplies the reference fingerprint.
procedure Run;
var Data:TMemoryStream;
    Pin:TRNLDTLSVerification.TFingerprint;
    Instance:TRNLInstance;
    Network:TRelayNetwork;
begin
 Data:=TMemoryStream.Create;
 try
  Data.LoadFromFile(ParamStr(2));
  TRNLDTLSVerification.ComputeFingerprint(Pin,Data.Memory^,Data.Size);
 finally
  Data.Free;
 end;

 // Both tests use the same local relay and a fresh allocation.
 Instance:=TRNLInstance.Create;
 Network:=nil;
 try
  Network:=TRelayNetwork.Create(Instance);
  Test(Instance,Network,Pin,true);
  Pin[0]:=Pin[0] xor 1;
  Test(Instance,Network,Pin,false);
 finally
  Network.Free;
  Instance.Free;
 end;
end;

begin
 Run;
 writeln('TURN over TLS passed, including wrong-pin rejection');
end.
