(******************************************************************************
 *                         RNL TEST HTTP SERVER                               *
 ******************************************************************************
 *                        Version 2026-11-27-00-00-0000                       *
 ******************************************************************************
 *                                                                            *
 * An HTTP/1.1 server on the loopback interface, just complete enough to      *
 * carry TRNLHTTPClient through what a download from the web involves:        *
 * keep-alive, chunked and close-delimited bodies, redirects across paths and *
 * hosts, 303 and 307, Range, a server which stalls, and the same over the   *
 * TLS 1.3 server with the test certificate chain.                            *
 *                                                                            *
 * One thread, one SocketWait over the listening sockets and every open       *
 * connection, the way the TURN stub does it - so a client which keeps a      *
 * connection idle while it opens another is served on both.                  *
 *                                                                            *
 * Not an anchor: both ends are RNL's. What says the client agrees with the   *
 * web is src/tools and a real server; what this says is that every path of   *
 * the client is taken and ends where it should.                              *
 *                                                                            *
 ******************************************************************************)
unit RNLTestHTTPServer;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}

interface

uses SysUtils,
     Classes,
     SyncObjs,
     RNL,
     RNLTestCertificates,
     RNLTestDTLSServer;

const RNL_TEST_HTTP_BIG_SIZE=1000000;

// The request buffer belongs to one TCP connection across keep-alive requests.
type PRNLTestHTTPServerConnection=^TRNLTestHTTPServerConnection;
     TRNLTestHTTPServerConnection=record
      Socket:TRNLSocket;
      TLS:TRNLTLS13Server;
      Incoming:TRNLRawByteString;
      CloseAfterSending:boolean;
      Stalled:boolean;
     end;

     TRNLTestHTTPServer=class(TThread)
      private
       fInstance:TRNLInstance;
       fNetwork:TRNLNetwork;
       fRandomGenerator:TRNLRandomGenerator;
       fCredentials:TRNLTLS13ServerCredentials;
       fLock:TCriticalSection;
       fListenSocket:TRNLSocket;
       fSecureListenSocket:TRNLSocket;
       fPort:TRNLUInt16;
       fSecurePort:TRNLUInt16;
       fConnections:array of TRNLTestHTTPServerConnection;
       fCountAccepted:TRNLSizeInt;
       fLastHeaders:TRNLRawByteString;
       function Listen(out aPort:TRNLUInt16):TRNLSocket;
       procedure Accept(const aListenSocket:TRNLSocket;const aSecure:boolean);
       procedure Transmit(var aConnection:TRNLTestHTTPServerConnection;const aData:TRNLRawByteString);
       procedure HandleRequests(var aConnection:TRNLTestHTTPServerConnection);
       function Respond(const aMethod,aPath,aHeaders,aBody:TRNLRawByteString;
                        var aConnection:TRNLTestHTTPServerConnection):TRNLRawByteString;
       procedure CloseConnection(const aIndex:TRNLSizeInt);
       function GetCountAccepted:TRNLSizeInt;
       function GetLastHeaders:TRNLRawByteString;
      protected
       procedure Execute; override;
      public
       constructor Create; reintroduce;
       destructor Destroy; override;
       // The body /big and /range serve: byte i is (i*7+3) and 255
       class function BigBody:TRNLRawByteString; static;
       property Port:TRNLUInt16 read fPort;
       property SecurePort:TRNLUInt16 read fSecurePort;
       property CountAccepted:TRNLSizeInt read GetCountAccepted;
       // The header block of the last request /headers was asked for
       property LastHeaders:TRNLRawByteString read GetLastHeaders;
     end;

// The test leaf and its intermediate in TLS wire order.
function TestServerCredentials:TRNLTLS13ServerCredentials;

implementation

var BigBodyCache:TRNLRawByteString='';

class function TRNLTestHTTPServer.BigBody:TRNLRawByteString;
var Index:TRNLSizeInt;
begin
 if length(BigBodyCache)<>RNL_TEST_HTTP_BIG_SIZE then begin
  SetLength(BigBodyCache,RNL_TEST_HTTP_BIG_SIZE);
  for Index:=0 to RNL_TEST_HTTP_BIG_SIZE-1 do begin
   BigBodyCache[Index+1]:=AnsiChar(((Index*7)+3) and 255);
  end;
 end;
 result:=BigBodyCache;
end;

// The root stays on the client so that verification needs the intermediate sent by the server.
function TestServerCredentials:TRNLTLS13ServerCredentials;
var Leaf,Intermediate:TRNLX509ChainEntry;
begin
 Leaf.Data:=@TRNLTestCertificates.Leaf[0];
 Leaf.Size:=SizeOf(TRNLTestCertificates.Leaf);
 Intermediate.Data:=@TRNLTestCertificates.Intermediate[0];
 Intermediate.Size:=SizeOf(TRNLTestCertificates.Intermediate);
 result:=TRNLTLS13ServerCredentials.Create([Leaf,Intermediate],RNL_TEST_LEAF_PRIVATE_KEY,
                                           SizeOf(RNL_TEST_LEAF_PRIVATE_KEY));
end;

// Both listeners are ready before the test thread starts.
constructor TRNLTestHTTPServer.Create;
begin
 fInstance:=TRNLInstance.Create;
 fNetwork:=TRNLRealNetwork.Create(fInstance);
 fRandomGenerator:=TRNLRandomGenerator.Create;
 fCredentials:=TestServerCredentials;
 fLock:=TCriticalSection.Create;
 fConnections:=nil;
 BigBody;
 fListenSocket:=Listen(fPort);
 fSecureListenSocket:=Listen(fSecurePort);
 FreeOnTerminate:=false;
 inherited Create(false);
end;

// The shared credentials outlive all of the secure connections.
destructor TRNLTestHTTPServer.Destroy;
var Index:TRNLSizeInt;
begin
 Terminate;
 WaitFor;
 for Index:=length(fConnections)-1 downto 0 do begin
  CloseConnection(Index);
 end;
 if fListenSocket<>RNL_SOCKET_NULL then begin
  fNetwork.SocketDestroy(fListenSocket);
 end;
 if fSecureListenSocket<>RNL_SOCKET_NULL then begin
  fNetwork.SocketDestroy(fSecureListenSocket);
 end;
 FreeAndNil(fLock);
 FreeAndNil(fCredentials);
 FreeAndNil(fRandomGenerator);
 FreeAndNil(fNetwork);
 FreeAndNil(fInstance);
 inherited Destroy;
end;

function TRNLTestHTTPServer.Listen(out aPort:TRNLUInt16):TRNLSocket;
var Address:TRNLAddress;
begin
 aPort:=0;
 result:=fNetwork.SocketCreate(RNL_SOCKET_TYPE_STREAM,RNL_IPV4);
 if result=RNL_SOCKET_NULL then begin
  exit;
 end;
 // Port zero, so the system picks one which is free, and then asked which it picked
 FillChar(Address,SizeOf(TRNLAddress),#0);
 Address.Host:=RNL_HOST_IPV4_LOCALHOST;
 Address.Port:=0;
 if fNetwork.SocketBind(result,@Address,RNL_IPV4) and fNetwork.SocketListen(result,16) and
    fNetwork.SocketGetAddress(result,Address,RNL_IPV4) then begin
  fNetwork.SocketSetOption(result,RNL_SOCKET_OPTION_NONBLOCK,1);
  aPort:=Address.Port;
 end else begin
  fNetwork.SocketDestroy(result);
  result:=RNL_SOCKET_NULL;
 end;
end;

// Each accepted socket has its own record layer on the secure listener.
procedure TRNLTestHTTPServer.Accept(const aListenSocket:TRNLSocket;const aSecure:boolean);
var Address:TRNLAddress;
    Socket:TRNLSocket;
    Index:TRNLSizeInt;
    Connection:PRNLTestHTTPServerConnection;
begin
 FillChar(Address,SizeOf(TRNLAddress),#0);
 Socket:=fNetwork.SocketAccept(aListenSocket,@Address,RNL_IPV4);
 if Socket=RNL_SOCKET_NULL then begin
  exit;
 end;
 fNetwork.SocketSetOption(Socket,RNL_SOCKET_OPTION_NONBLOCK,1);
 Index:=length(fConnections);
 SetLength(fConnections,Index+1);

 // The server waits for a ClientHello before sending anything.
 Connection:=@fConnections[Index];
 Connection^.Socket:=Socket;
 Connection^.Incoming:='';
 Connection^.CloseAfterSending:=false;
 Connection^.Stalled:=false;
 if aSecure then begin
  Connection^.TLS:=TRNLTLS13Server.Create(fRandomGenerator,fCredentials,'http/1.1');
  Connection^.TLS.Start;
 end else begin
  Connection^.TLS:=nil;
 end;
 fLock.Acquire;
 try
  inc(fCountAccepted);
 finally
  fLock.Release;
 end;
end;

procedure TRNLTestHTTPServer.CloseConnection(const aIndex:TRNLSizeInt);
var Index:TRNLSizeInt;
begin
 if fConnections[aIndex].Socket<>RNL_SOCKET_NULL then begin
  fNetwork.SocketShutdown(fConnections[aIndex].Socket,RNL_SOCKET_SHUTDOWN_READ_WRITE);
  fNetwork.SocketDestroy(fConnections[aIndex].Socket);
 end;
 FreeAndNil(fConnections[aIndex].TLS);
 for Index:=aIndex to length(fConnections)-2 do begin
  fConnections[Index]:=fConnections[Index+1];
 end;
 SetLength(fConnections,length(fConnections)-1);
end;

// A call without response data drains the handshake or a pending alert.
procedure TRNLTestHTTPServer.Transmit(var aConnection:TRNLTestHTTPServerConnection;const aData:TRNLRawByteString);
var Size,Offset,Sent:TRNLSizeInt;
    Plain:TRNLRawByteString;
    Conditions:TRNLSocketWaitConditions;
begin
 if assigned(aConnection.TLS) then begin
  if length(aData)>0 then begin
   aConnection.TLS.Send(aData[1],length(aData));
  end;
  Size:=aConnection.TLS.OutgoingSize;
  SetLength(Plain,Size);
  if Size>0 then begin
   aConnection.TLS.PopOutgoing(Plain[1],Size);
  end;
 end else begin
  Plain:=aData;
 end;

 // Short writes leave the remaining bytes at the front of the next send.
 Offset:=1;
 while Offset<=length(Plain) do begin
  Sent:=fNetwork.SendStream(aConnection.Socket,Plain[Offset],(length(Plain)-Offset)+1);
  if Sent<0 then begin
   break;
  end;
  if Sent=0 then begin
   Conditions:=[RNL_SOCKET_WAIT_CONDITION_IO_SEND];
   fNetwork.SocketWait([aConnection.Socket],Conditions,100);
  end;
  inc(Offset,Sent);
 end;
end;

function TRNLTestHTTPServer.Respond(const aMethod,aPath,aHeaders,aBody:TRNLRawByteString;
                                    var aConnection:TRNLTestHTTPServerConnection):TRNLRawByteString;
var Body,Range:TRNLRawByteString;
    Position,Code,Start:TRNLSizeInt;
 function Simple(const aStatus,aBody:TRNLRawByteString):TRNLRawByteString;
 begin
  result:='HTTP/1.1 '+aStatus+#13#10'Content-Length: '+TRNLRawByteString(IntToStr(length(aBody)))+#13#10#13#10+aBody;
 end;
 function Redirect(const aStatus,aLocation:TRNLRawByteString):TRNLRawByteString;
 begin
  result:='HTTP/1.1 '+aStatus+#13#10'Location: '+aLocation+#13#10+
          'Content-Length: 14'#13#10#13#10'go elsewhere.'#10;
 end;
 function HeaderValue(const aName:TRNLRawByteString):TRNLRawByteString;
 var Lines,Line:TRNLRawByteString;
     LinePosition:TRNLSizeInt;
 begin
  result:='';
  Lines:=aHeaders;
  while length(Lines)>0 do begin
   LinePosition:=Pos(TRNLRawByteString(#13#10),Lines);
   if LinePosition=0 then begin
    Line:=Lines;
    Lines:='';
   end else begin
    Line:=Copy(Lines,1,LinePosition-1);
    Delete(Lines,1,LinePosition+1);
   end;
   if LowerCase(Copy(Line,1,length(aName)+1))=LowerCase(aName)+':' then begin
    result:=Trim(Copy(Line,length(aName)+2,MaxInt));
    exit;
   end;
  end;
 end;
begin
 if aPath='/plain' then begin
  result:=Simple('200 OK','Hello, world!');
 end else if aPath='/chunked' then begin
  result:='HTTP/1.1 200 OK'#13#10'Transfer-Encoding: chunked'#13#10#13#10+
          '7;x=y'#13#10'chunked'#13#10'6'#13#10' hello'#13#10'0'#13#10#13#10;
 end else if aPath='/close' then begin
  result:='HTTP/1.1 200 OK'#13#10'Connection: close'#13#10#13#10'until the connection ends';
  aConnection.CloseAfterSending:=true;
 end else if Copy(aPath,1,10)='/redirect/' then begin
  Code:=StrToIntDef(String(Copy(aPath,11,MaxInt)),0);
  if Code>0 then begin
   result:=Redirect('302 Found','/redirect/'+TRNLRawByteString(IntToStr(Code-1)));
  end else begin
   result:=Simple('200 OK','redirected');
  end;
 end else if aPath='/dir/relative' then begin
  result:=Redirect('301 Moved Permanently','../plain');
 end else if aPath='/see-other' then begin
  result:=Redirect('303 See Other','/method');
 end else if aPath='/temporary' then begin
  result:=Redirect('307 Temporary Redirect','/method');
 end else if aPath='/method' then begin
  result:=Simple('200 OK',aMethod+':'+aBody);
 end else if aPath='/loop' then begin
  result:=Redirect('302 Found','/loop');
 end else if aPath='/big' then begin
  result:=Simple('200 OK',BigBody);
 end else if aPath='/range' then begin
  Range:=HeaderValue('Range');
  if Copy(Range,1,6)='bytes=' then begin
   Position:=Pos(TRNLRawByteString('-'),Range);
   Start:=StrToIntDef(String(Copy(Range,7,Position-7)),-1);
   if (Start>=0) and (Start<RNL_TEST_HTTP_BIG_SIZE) then begin
    Body:=Copy(BigBody,Start+1,MaxInt);
    result:='HTTP/1.1 206 Partial Content'#13#10+
            'Content-Range: bytes '+TRNLRawByteString(IntToStr(Start))+'-'+
            TRNLRawByteString(IntToStr(RNL_TEST_HTTP_BIG_SIZE-1))+'/'+TRNLRawByteString(IntToStr(RNL_TEST_HTTP_BIG_SIZE))+#13#10+
            'Content-Length: '+TRNLRawByteString(IntToStr(length(Body)))+#13#10#13#10+Body;
   end else begin
    result:='HTTP/1.1 416 Range Not Satisfiable'#13#10'Content-Range: bytes */'+
            TRNLRawByteString(IntToStr(RNL_TEST_HTTP_BIG_SIZE))+#13#10'Content-Length: 0'#13#10#13#10;
   end;
  end else begin
   result:=Simple('200 OK',BigBody);
  end;
 end else if aPath='/range-wrong' then begin
  // Partial content, but from somewhere else than was asked for
  Body:=Copy(BigBody,11,MaxInt);
  result:='HTTP/1.1 206 Partial Content'#13#10+
          'Content-Range: bytes 10-'+TRNLRawByteString(IntToStr(RNL_TEST_HTTP_BIG_SIZE-1))+'/'+
          TRNLRawByteString(IntToStr(RNL_TEST_HTTP_BIG_SIZE))+#13#10+
          'Content-Length: '+TRNLRawByteString(IntToStr(length(Body)))+#13#10#13#10+Body;
 end else if aPath='/then-drop' then begin
  // A keep-alive response, and then the connection is closed without a word, the way a server does
  // with connections it has kept idle long enough
  result:=Simple('200 OK','dropped after this');
  aConnection.CloseAfterSending:=true;
 end else if aPath='/stall' then begin
  // Headers which promise a body, and then nothing, ever
  result:='HTTP/1.1 200 OK'#13#10'Content-Length: 10'#13#10#13#10;
  aConnection.Stalled:=true;
 end else if Copy(aPath,1,10)='/to-other/' then begin
  // To the same server under another name, which the client maps to it
  result:=Redirect('302 Found','http://other.test:'+TRNLRawByteString(IntToStr(fPort))+'/headers');
 end else if aPath='/to-same' then begin
  result:=Redirect('302 Found','/headers');
 end else if aPath='/headers' then begin
  fLock.Acquire;
  try
   fLastHeaders:=aHeaders;
  finally
   fLock.Release;
  end;
  result:=Simple('200 OK','seen');
 end else begin
  result:=Simple('404 Not Found','not here');
 end;
 if aMethod='HEAD' then begin
  Position:=Pos(TRNLRawByteString(#13#10#13#10),result);
  if Position>0 then begin
   result:=Copy(result,1,Position+3);
  end;
 end;
end;

procedure TRNLTestHTTPServer.HandleRequests(var aConnection:TRNLTestHTTPServerConnection);
var HeaderEnd,LineEnd,Position,BodySize:TRNLSizeInt;
    RequestLine,Method,Path,Headers,Body,Response:TRNLRawByteString;
begin
 while not (aConnection.Stalled or aConnection.CloseAfterSending) do begin
  HeaderEnd:=Pos(TRNLRawByteString(#13#10#13#10),aConnection.Incoming);
  if HeaderEnd=0 then begin
   break;
  end;
  LineEnd:=Pos(TRNLRawByteString(#13#10),aConnection.Incoming);
  RequestLine:=Copy(aConnection.Incoming,1,LineEnd-1);
  Headers:=Copy(aConnection.Incoming,LineEnd+2,(HeaderEnd-LineEnd)-2+2);
  Position:=Pos(TRNLRawByteString(' '),RequestLine);
  Method:=Copy(RequestLine,1,Position-1);
  Path:=Copy(RequestLine,Position+1,MaxInt);
  Position:=Pos(TRNLRawByteString(' '),Path);
  Path:=Copy(Path,1,Position-1);
  BodySize:=0;
  Position:=Pos(TRNLRawByteString('Content-Length: '),Headers);
  if Position>0 then begin
   Body:=Copy(Headers,Position+16,MaxInt);
   BodySize:=StrToIntDef(String(Copy(Body,1,Pos(TRNLRawByteString(#13#10),Body)-1)),0);
  end;
  if length(aConnection.Incoming)<(HeaderEnd+3+BodySize) then begin
   break;
  end;
  Body:=Copy(aConnection.Incoming,HeaderEnd+4,BodySize);
  Delete(aConnection.Incoming,1,HeaderEnd+3+BodySize);
  Response:=Respond(Method,Path,Headers,Body,aConnection);
  Transmit(aConnection,Response);
 end;
end;

// One thread drives both listeners and every active connection.
procedure TRNLTestHTTPServer.Execute;
type // One read from a nonblocking socket.
     TBuffer=array[0..65535] of TRNLUInt8;
var Sockets:TRNLSocketArray;
    Conditions:TRNLSocketWaitConditions;
    Buffer:TBuffer;
    Connection:PRNLTestHTTPServerConnection;
    Index,Size:TRNLSizeInt;
    Data:TRNLRawByteString;
    Gone:boolean;
begin
 while not Terminated do begin
  Sockets:=nil;
  SetLength(Sockets,length(fConnections)+2);
  Sockets[0]:=fListenSocket;
  Sockets[1]:=fSecureListenSocket;
  for Index:=0 to length(fConnections)-1 do begin
   Sockets[Index+2]:=fConnections[Index].Socket;
  end;
  Conditions:=[RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE];
  if not fNetwork.SocketWait(Sockets,Conditions,50) then begin
   continue;
  end;
  if not (RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE in Conditions) then begin
   continue;
  end;

  // The next pass reads any pending bytes, including those from newly accepted sockets.
  Accept(fListenSocket,false);
  Accept(fSecureListenSocket,true);
  Index:=0;
  while Index<length(fConnections) do begin
   Gone:=false;
   Connection:=@fConnections[Index];
   Size:=fNetwork.ReceiveStream(Connection^.Socket,Buffer,SizeOf(Buffer));
   if Size<0 then begin
    Gone:=true;
   end else if Size>0 then begin
    if assigned(Connection^.TLS) then begin
     Connection^.TLS.ProcessIncoming(Buffer,Size);
     Transmit(Connection^,'');
     Size:=Connection^.TLS.ApplicationDataSize;
     SetLength(Data,Size);
     if Size>0 then begin
      Connection^.TLS.PopApplicationData(Data[1],Size);
     end;
     Gone:=Connection^.TLS.State in [TRNLTLS13Phase.Failed,TRNLTLS13Phase.Closed];
    end else begin
     SetLength(Data,Size);
     Move(Buffer,Data[1],Size);
    end;

    // Both listeners feed the same request parser.
    Connection^.Incoming:=Connection^.Incoming+Data;
    HandleRequests(Connection^);
    if Connection^.CloseAfterSending then begin
     if assigned(Connection^.TLS) then begin
      Connection^.TLS.Close;
      Transmit(Connection^,'');
     end;
     Gone:=true;
    end;
   end;
   if Gone then begin
    CloseConnection(Index);
   end else begin
    inc(Index);
   end;
  end;
 end;
end;

function TRNLTestHTTPServer.GetCountAccepted:TRNLSizeInt;
begin
 fLock.Acquire;
 try
  result:=fCountAccepted;
 finally
  fLock.Release;
 end;
end;

function TRNLTestHTTPServer.GetLastHeaders:TRNLRawByteString;
begin
 fLock.Acquire;
 try
  result:=fLastHeaders;
 finally
  fLock.Release;
 end;
end;

end.
