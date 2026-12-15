{ A loopback HTTPS listener for a small health endpoint. Each accepted socket serves one request.
  The listener shares the ECDSA credentials across connections and bounds the header size and time.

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
program httpsserver;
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

// Each operation has a deadline in milliseconds.
const Timeout=10000;
      MaximumHeaderSize=16384;

// Only GET / has a response body. The connection closes after the first response.
procedure ServeRequest(const aConnection:TRNLHTTPConnection;const aInstance:TRNLInstance);
var Header,Response,Body:TRNLRawByteString;
    Count,Size,Position:TRNLSizeInt;
    Deadline,Remaining:TRNLInt64;
begin
 // The whole header must arrive before the deadline, even when sent a byte at a time.
 Deadline:=TRNLInt64(aInstance.Time)+Timeout;
 SetLength(Header,MaximumHeaderSize);
 Count:=0;
 Position:=1;
 repeat
  Remaining:=Deadline-TRNLInt64(aInstance.Time);
  if (Remaining<=0) or (Count>=MaximumHeaderSize) then begin
   exit;
  end;
  Size:=aConnection.Read(Header[Count+1],MaximumHeaderSize-Count,Remaining);
  if Size<=0 then begin
   exit;
  end;
  inc(Count,Size);

  // Only the last three bytes of an incomplete delimiter can overlap the next read.
  while (Position+3<=Count) and (Copy(Header,Position,4)<>#13#10#13#10) do begin
   inc(Position);
  end;
 until Position+3<=Count;

 // The fixed response never reflects input from the client.
 if Copy(Header,1,16)='GET / HTTP/1.1'#13#10 then begin
  Body:='{"status":"ok"}'#10;
  Response:='HTTP/1.1 200 OK'#13#10;
 end else begin
  Body:='';
  Response:='HTTP/1.1 404 Not Found'#13#10;
 end;
 Response:=Response+'Content-Type: application/json'#13#10+
           'Content-Length: '+TRNLRawByteString(IntToStr(length(Body)))+#13#10+
           'Connection: close'#13#10#13#10+Body;
 if aConnection.Write(Response[1],length(Response),Timeout) then begin
  aConnection.ShutdownTLS(Timeout);
 end;
end;

// A sequential listener can reuse the connection object and random generator after each close.
procedure Listen(const aNetwork:TRNLNetwork;const aInstance:TRNLInstance;
                 const aCredentials:TRNLTLS13ServerCredentials;const aPort:TRNLUInt16;const aCount:TRNLInt32);
var Listener,Peer:TRNLSocket;
    Address:TRNLAddress;
    Generator:TRNLRandomGenerator;
    Connection:TRNLHTTPConnection;
    Remaining:TRNLInt32;
begin
 Listener:=aNetwork.SocketCreate(RNL_SOCKET_TYPE_STREAM,RNL_IPV4);
 if Listener=RNL_SOCKET_NULL then begin
  raise ERNL.Create('Could not create a TCP socket');
 end;
 Generator:=nil;
 Connection:=nil;
 try
  // Port zero lets the system choose an available port for an automated test.
  FillChar(Address,SizeOf(TRNLAddress),#0);
  Address.Host:=RNL_HOST_IPV4_LOCALHOST;
  Address.Port:=aPort;
  if not (aNetwork.SocketBind(Listener,@Address,RNL_IPV4) and aNetwork.SocketListen(Listener,16) and
          aNetwork.SocketGetAddress(Listener,Address,RNL_IPV4)) then begin
   raise ERNL.Create('Could not start the loopback listener');
  end;
  Generator:=TRNLRandomGenerator.Create;
  Connection:=TRNLHTTPConnection.Create(aNetwork,aInstance);
  writeln('https://localhost:',Address.Port,'/');
  Flush(Output);

  // AcceptTLS takes ownership of Peer, including when a client fails the handshake.
  Remaining:=aCount;
  repeat
   Peer:=aNetwork.SocketAccept(Listener,@Address,RNL_IPV4);
   if Peer=RNL_SOCKET_NULL then begin
    raise ERNL.Create('Could not accept a TCP connection');
   end;
   try
    if Connection.AcceptTLS(Peer,Generator,aCredentials,Timeout) then begin
     ServeRequest(Connection,aInstance);
    end;
   finally
    Connection.Close;
   end;
   if Remaining>0 then begin
    dec(Remaining);
   end;
  until (aCount>0) and (Remaining=0);
 finally
  Connection.Free;
  Generator.Free;
  aNetwork.SocketDestroy(Listener);
 end;
end;

// The public PEM and fingerprint let a loopback client identify this run. The private key
// stays in memory and the server retains its own copy of the scalar.
function LocalCredentials:TRNLTLS13ServerCredentials;
var Certificate,Key:TRNLRawByteString;
begin
 try
  result:=TRNLTLS13ServerCredentials.CreateSelfSigned('localhost',['localhost','127.0.0.1','::1'],Certificate,Key);
  try
   write(Certificate);
   writeln('SHA-256 ',result.FingerprintSHA256);
  except
   result.Free;
   raise;
  end;
 finally
  if length(Key)>0 then begin
   FillChar(Key[1],length(Key),#0);
  end;
 end;
end;

// The optional connection count limits a test run. Zero keeps the listener running.
procedure Run;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Credentials:TRNLTLS13ServerCredentials;
    Port,Count,Required:TRNLInt32;
    SelfSigned:boolean;
begin
 SelfSigned:=ParamStr(1)='--self-signed';
 if SelfSigned then begin
  Required:=1;
 end else begin
  Required:=2;
 end;
 if (ParamCount<Required) or (ParamCount>Required+2) then begin
  raise ERNL.Create('Usage: httpsserver (--self-signed | fullchain.pem key.pem) [port [connections]]');
 end;
 Port:=8443;
 Count:=0;
 if ParamCount>Required then begin
  Port:=StrToInt(ParamStr(Required+1));
 end;
 if ParamCount=Required+2 then begin
  Count:=StrToInt(ParamStr(Required+2));
 end;
 if (Port<0) or (Port>65535) or (Count<0) then begin
  raise ERNL.Create('Invalid port or connection count');
 end;

 // Invalid credentials stop startup before the listener opens.
 Instance:=TRNLInstance.Create;
 Network:=nil;
 Credentials:=nil;
 try
  if SelfSigned then begin
   Credentials:=LocalCredentials;
  end else begin
   Credentials:=TRNLTLS13ServerCredentials.FromFiles(ParamStr(1),ParamStr(2));
  end;
  Network:=TRNLRealNetwork.Create(Instance);
  Listen(Network,Instance,Credentials,Port,Count);
 finally
  Network.Free;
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
