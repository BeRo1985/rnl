{ A loopback DTLS echo server. The socket serves one validated peer at a time.

  Copyright (C) 2026, Benjamin Rosseaux

  This software is provided 'as-is', without any express or implied warranty. In no event will the
  authors be held liable for any damages arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose, including commercial
  applications, and to alter it and redistribute it freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not claim that you wrote the
     original software. If you use this software in a product, an acknowledgment in the product
     documentation would be appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be misrepresented as
     being the original software.
  3. This notice may not be removed or altered from any source distribution. }
program dtlsserver;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$ifdef Windows}
 {$apptype console}
{$endif}
{$h+}

uses {$ifdef unix}
      cthreads,
     {$endif}
     SysUtils,
     RNL in '../../src/RNL.pas';

const Timeout=15000;
      MaximumPacketSize=65535;

type // UDP supplies the peer address and one complete datagram on each receive.
     TPacket=array[0..MaximumPacketSize-1] of TRNLUInt8;

// The first authenticated application datagram is echoed and followed by close_notify.
procedure Serve(const aNetwork:TRNLRealNetwork;const aInstance:TRNLInstance;const aSocket:TRNLSocket;
                const aListener:TRNLDTLSListener;const aCount:TRNLInt32);
var Peer,Source:TRNLAddress;
    Server:TRNLDTLSServer;
    Packet,Reply:TPacket;
    Size,ReplySize:TRNLSizeInt;
    Remaining:TRNLInt32;
    Conditions:TRNLSocketWaitConditions;
    Now_,Deadline:TRNLTime;
begin
 Server:=nil;
 Remaining:=aCount;
 try
  repeat
   // The listener has no per-peer allocation until it receives a valid cookie.
   Conditions:=[RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE];
   if aNetwork.SocketWait([aSocket],Conditions,50) and (RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE in Conditions) then begin
    Size:=aNetwork.Receive(aSocket,@Source,Packet,SizeOf(Packet),RNL_IPV4);
    if Size>0 then begin
     Now_:=aInstance.Time;
     if assigned(Server) then begin
      Server.ProcessDatagram(Source,Packet,Size,Now_);
     end else begin
      Server:=aListener.Accept(Source,Packet,Size,Now_,Reply,ReplySize,SizeOf(Reply));
      if ReplySize>0 then begin
       aNetwork.Send(aSocket,@Source,Reply,ReplySize,RNL_IPV4);
      end;
      if assigned(Server) then begin
       Peer:=Server.Peer;
       Deadline:=TRNLUInt64(Now_)+Timeout;
      end;
     end;
    end;
   end;

   // Timers and queued outgoing records are serviced even if nothing arrived.
   if assigned(Server) then begin
    Now_:=aInstance.Time;
    Server.Update(Now_);
    if Server.PopApplicationData(Packet,Size,SizeOf(Packet)) then begin
     if Server.Send(Packet,Size) and (Remaining>0) then begin
      dec(Remaining);
     end;
     Server.Close;
    end;
    while Server.PopOutgoingDatagram(Reply,ReplySize,SizeOf(Reply)) do begin
     aNetwork.Send(aSocket,@Peer,Reply,ReplySize,RNL_IPV4);
    end;
    if (Server.State>=TRNLDTLSServerState.Closed) or (Now_>=Deadline) then begin
     FreeAndNil(Server);
    end;
   end;
  until (aCount>0) and (Remaining=0);
 finally
  Server.Free;
 end;
end;

// Port zero requests a free UDP port. The optional count limits an interoperability test.
procedure Run;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Credentials:TRNLTLS13ServerCredentials;
    Generator:TRNLRandomGenerator;
    Listener:TRNLDTLSListener;
    Address:TRNLAddress;
    Socket:TRNLSocket;
    Port,Count:TRNLInt32;
begin
 if (ParamCount<2) or (ParamCount>4) then begin
  raise ERNL.Create('Usage: dtlsserver fullchain.pem key.pem [port [responses]]');
 end;
 Port:=4444;
 Count:=0;
 if ParamCount>=3 then begin
  Port:=StrToInt(ParamStr(3));
 end;
 if ParamCount>=4 then begin
  Count:=StrToInt(ParamStr(4));
 end;
 if (Port<0) or (Port>65535) or (Count<0) then begin
  raise ERNL.Create('Invalid port or response count');
 end;

 // The listener shares the credentials across all associations.
 Instance:=TRNLInstance.Create;
 Network:=nil;
 Credentials:=nil;
 Generator:=nil;
 Listener:=nil;
 Socket:=RNL_SOCKET_NULL;
 try
  Credentials:=TRNLTLS13ServerCredentials.FromFiles(ParamStr(1),ParamStr(2));
  Generator:=TRNLRandomGenerator.Create;
  Listener:=TRNLDTLSListener.Create(Generator,Credentials);
  Network:=TRNLRealNetwork.Create(Instance);

  // The example binds only the IPv4 loopback interface.
  Address:=TRNLAddress.CreateFromString('127.0.0.1');
  Address.Port:=Port;
  Socket:=Network.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
  if (Socket=RNL_SOCKET_NULL) or not Network.SocketBind(Socket,@Address,RNL_IPV4) or
     not Network.SocketGetAddress(Socket,Address,RNL_IPV4) or
     not Network.SocketSetOption(Socket,RNL_SOCKET_OPTION_NONBLOCK,1) then begin
   raise ERNL.Create('Could not bind the UDP socket');
  end;
  writeln('dtls://localhost:',Address.Port,'/');
  Flush(Output);
  Serve(Network,Instance,Socket,Listener,Count);
 finally
  if Socket<>RNL_SOCKET_NULL then begin
   Network.SocketDestroy(Socket);
  end;
  Network.Free;
  Listener.Free;
  Generator.Free;
  Credentials.Free;
  Instance.Free;
 end;
end;

begin
 try
  Run;
 except
  on Error:Exception do begin
   writeln(Error.Message);
   Halt(1);
  end;
 end;
end.
