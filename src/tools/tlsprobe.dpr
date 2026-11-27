(******************************************************************************
 *                              RNL TLS PROBE                                 *
 ******************************************************************************
 *                                                                            *
 * Drives TRNLTLS13Client through a handshake with a real server over TCP,    *
 * sends one HTTP/1.1 request and prints what comes back.                     *
 *                                                                            *
 * Not part of the suite: it needs the network, and the suite is hermetic.    *
 * It is what shows that the client agrees with a TLS stack it did not write. *
 * The suite drives it against a stub built from RNL's own code, which proves *
 * the two halves agree with each other and nothing more.                     *
 *                                                                            *
 * Build:                                                                     *
 *   cd src/tools && fpc -Mdelphi -Fu.. tlsprobe.dpr                          *
 *                                                                            *
 * Run:                                                                       *
 *   ./tlsprobe [--root=root.der ...] [--pin=sha256hex] [--alpn=http/1.1]     *
 *              [--path=/] host [port]                                        *
 *                                                                            *
 * Roots are DER files. Without --root and without --pin the roots are the    *
 * operating system's, through TRNLX509TrustStore.AddSystemRoots.             *
 *                                                                            *
 ******************************************************************************)
program tlsprobe;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}
uses {$ifdef unix}
      cthreads,
     {$endif}
     SysUtils,
     Classes,
     DateUtils,
     RNL;

const DEFAULT_PORT=443;
      DEADLINE_MILLISECONDS=20000;

var Instance:TRNLInstance;
    Real_:TRNLRealNetwork;
    RandomGenerator:TRNLRandomGenerator;
    Roots:TRNLX509.TChainEntries;
    RootData:array[0..TRNLX509.MaximumChainLength-1] of TRNLRawByteString;
    CountRoots:TRNLSizeInt;
    Verification:TRNLDTLSVerification;
    Pinned:boolean;
    Store:TRNLX509TrustStore;
    Protocols:TRNLRawByteString;
    Path:TRNLRawByteString;

function StateName(const aState:TRNLTLS13ClientState):TRNLRawByteString;
begin
 case aState of
  RNL_TLS13_CLIENT_STATE_IDLE:begin result:='idle'; end;
  RNL_TLS13_CLIENT_STATE_AWAITING_SERVER_HELLO:begin result:='awaiting ServerHello'; end;
  RNL_TLS13_CLIENT_STATE_AWAITING_ENCRYPTED_EXTENSIONS:begin result:='awaiting EncryptedExtensions'; end;
  RNL_TLS13_CLIENT_STATE_AWAITING_CERTIFICATE:begin result:='awaiting Certificate'; end;
  RNL_TLS13_CLIENT_STATE_AWAITING_CERTIFICATE_VERIFY:begin result:='awaiting CertificateVerify'; end;
  RNL_TLS13_CLIENT_STATE_AWAITING_SERVER_FINISHED:begin result:='awaiting Finished'; end;
  RNL_TLS13_CLIENT_STATE_ESTABLISHED:begin result:='established'; end;
  RNL_TLS13_CLIENT_STATE_CLOSED:begin result:='closed by the server'; end;
  else begin result:='failed'; end;
 end;
end;

function FailureName(const aFailure:TRNLDTLS12ClientFailure):TRNLRawByteString;
begin
 case aFailure of
  RNL_DTLS12_CLIENT_FAILURE_NONE:begin result:='none'; end;
  RNL_DTLS12_CLIENT_FAILURE_ALERT:begin result:='alert from the server'; end;
  RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE:begin result:='malformed message'; end;
  RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE:begin result:='unexpected message'; end;
  RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_CURVE:begin result:='unsupported group'; end;
  RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE:begin result:='bad certificate'; end;
  RNL_DTLS12_CLIENT_FAILURE_BAD_KEY_EXCHANGE_SIGNATURE:begin result:='bad CertificateVerify'; end;
  RNL_DTLS12_CLIENT_FAILURE_BAD_FINISHED:begin result:='bad Finished'; end;
  RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_VERSION:begin result:='the server does not speak TLS 1.3'; end;
  else begin result:='internal'; end;
 end;
end;

function SuiteName(const aCipherSuite:TRNLUInt16):TRNLRawByteString;
begin
 case aCipherSuite of
  TRNLTLS13CipherSuite.AES_128_GCM_SHA256:begin result:='TLS_AES_128_GCM_SHA256'; end;
  TRNLTLS13CipherSuite.AES_256_GCM_SHA384:begin result:='TLS_AES_256_GCM_SHA384'; end;
  TRNLTLS13CipherSuite.CHACHA20_POLY1305_SHA256:begin result:='TLS_CHACHA20_POLY1305_SHA256'; end;
  else begin result:='none'; end;
 end;
end;

function LoadRoot(const aFileName:string):boolean;
var Stream:TFileStream;
begin
 result:=false;
 if CountRoots>=TRNLX509.MaximumChainLength then begin
  exit;
 end;
 try
  Stream:=TFileStream.Create(aFileName,fmOpenRead or fmShareDenyNone);
  try
   SetLength(RootData[CountRoots],Stream.Size);
   Stream.ReadBuffer(RootData[CountRoots][1],Stream.Size);
  finally
   FreeAndNil(Stream);
  end;
 except
  on e:Exception do begin
   writeln('  could not read ',aFileName,': ',e.Message);
   exit;
  end;
 end;
 Roots[CountRoots].Data:=PRNLUInt8Array(TRNLPointer(@RootData[CountRoots][1]));
 Roots[CountRoots].Size:=Length(RootData[CountRoots]);
 inc(CountRoots);
 result:=true;
end;

function LoadPin(const aArgument:string):boolean;
var Fingerprint:TRNLDTLSVerification.TFingerprint;
    Index:TRNLSizeInt;
    Text_:string;
begin
 result:=false;
 Text_:=StringReplace(aArgument,':','',[rfReplaceAll]);
 if Length(Text_)<>64 then begin
  writeln('  a pin is a SHA-256 in hex, 64 characters');
  exit;
 end;
 for Index:=0 to 31 do begin
  Fingerprint[Index]:=TRNLUInt8(StrToInt('$'+Copy(Text_,(Index*2)+1,2)));
 end;
 if not Pinned then begin
  Verification.InitializeFingerprints;
  Pinned:=true;
 end;
 result:=Verification.AddFingerprint(Fingerprint);
end;

function Probe(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):boolean;
var ServerAddress:TRNLAddress;
    Socket:TRNLSocket;
    Family:TRNLAddressFamily;
    Client:TRNLTLS13Client;
    Buffer:array[0..65535] of TRNLUInt8;
    Size,Sent,Offset:TRNLSizeInt;
    Conditions:TRNLSocketWaitConditions;
    Started:TRNLUInt64;
    Request:TRNLRawByteString;
    RequestSent,PeerGone:boolean;
    Response:TRNLRawByteString;
    CountResponse:TRNLSizeInt;
begin

 result:=false;

 ServerAddress.Port:=aPort;
 if not Real_.AddressSetHost(ServerAddress,aHost) then begin
  writeln('  ',aHost,' does not resolve');
  exit;
 end;
 Family:=ServerAddress.GetAddressFamily;
 Socket:=Real_.SocketCreate(RNL_SOCKET_TYPE_STREAM,Family);
 if Socket=RNL_SOCKET_NULL then begin
  writeln('  no socket');
  exit;
 end;
 try

  if not Real_.SocketConnect(Socket,ServerAddress,Family) then begin
   writeln('  could not connect');
   exit;
  end;
  Real_.SocketSetOption(Socket,RNL_SOCKET_OPTION_NONBLOCK,1);

  Client:=TRNLTLS13Client.Create(RandomGenerator,aHost,Verification,Protocols);
  try

   Client.Start;
   Started:=TRNLUInt64(Instance.Time);
   RequestSent:=false;
   PeerGone:=false;
   Response:='';
   CountResponse:=0;

   repeat

    // Out first, whatever the client has, then wait for whatever comes back
    while Client.OutgoingSize>0 do begin
     Size:=Client.PopOutgoing(Buffer,SizeOf(Buffer));
     Offset:=0;
     while Offset<Size do begin
      Sent:=Real_.SendStream(Socket,Buffer[Offset],Size-Offset);
      if Sent<0 then begin
       writeln('  the connection broke while sending');
       PeerGone:=true;
       break;
      end;
      inc(Offset,Sent);
      if Sent=0 then begin
       Conditions:=[RNL_SOCKET_WAIT_CONDITION_IO_SEND];
       Real_.SocketWait([Socket],Conditions,100);
      end;
     end;
     if PeerGone then begin
      break;
     end;
    end;

    if (Client.State=RNL_TLS13_CLIENT_STATE_ESTABLISHED) and not RequestSent then begin
     writeln('  established: ',SuiteName(Client.CipherSuite),', ALPN "',Client.Protocol,'"');
     Request:='GET '+Path+' HTTP/1.1'#13#10+
              'Host: '+aHost+#13#10+
              'User-Agent: rnl-tlsprobe'#13#10+
              'Accept-Encoding: identity'#13#10+
              'Connection: close'#13#10#13#10;
     Client.Send(Request[1],Length(Request));
     RequestSent:=true;
     continue;
    end;

    if (Client.State=RNL_TLS13_CLIENT_STATE_FAILED) or
       (Client.State=RNL_TLS13_CLIENT_STATE_CLOSED) or PeerGone then begin
     break;
    end;

    Conditions:=[RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE];
    if Real_.SocketWait([Socket],Conditions,200) and
       (RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE in Conditions) then begin
     Size:=Real_.ReceiveStream(Socket,Buffer,SizeOf(Buffer));
     if Size<0 then begin
      PeerGone:=true;
     end else if Size>0 then begin
      Client.ProcessIncoming(Buffer,Size);
     end;
    end;

    while Client.ApplicationDataSize>0 do begin
     Size:=Client.PopApplicationData(Buffer,SizeOf(Buffer));
     inc(CountResponse,Size);
     if Length(Response)<4096 then begin
      SetLength(Response,Length(Response)+Size);
      Move(Buffer,Response[Length(Response)-Size+1],Size);
     end;
    end;

   until (TRNLUInt64(Instance.Time)-Started)>DEADLINE_MILLISECONDS;

   while Client.ApplicationDataSize>0 do begin
    Size:=Client.PopApplicationData(Buffer,SizeOf(Buffer));
    inc(CountResponse,Size);
   end;

   writeln('  state: ',StateName(Client.State));
   if Client.State=RNL_TLS13_CLIENT_STATE_FAILED then begin
    writeln('  failure: ',FailureName(Client.Failure));
    if Client.Failure=RNL_DTLS12_CLIENT_FAILURE_ALERT then begin
     writeln('  alert from the server: ',Client.AlertDescription);
    end;
    if Client.SentAlertDescription<>0 then begin
     writeln('  alert sent: ',Client.SentAlertDescription);
    end;
    if Client.Failure=RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE then begin
     writeln('  certificate verdict: ',Ord(Client.CertificateVerdict));
    end;
   end;
   if PeerGone then begin
    writeln('  the server closed the connection');
   end;
   writeln('  received ',CountResponse,' bytes of application data');
   if Length(Response)>0 then begin
    if Pos(#13#10,Response)>0 then begin
     writeln('  first line: ',Copy(Response,1,Pos(#13#10,Response)-1));
    end;
   end;
   result:=RequestSent and (CountResponse>0) and (Client.State<>RNL_TLS13_CLIENT_STATE_FAILED);

  finally
   FreeAndNil(Client);
  end;

 finally
  Real_.SocketDestroy(Socket);
 end;

end;

var Index:TRNLSizeInt;
    Argument,Host:string;
    Port:TRNLUInt16;
    Clock:TRNLInt64;
begin

 Instance:=TRNLInstance.Create;
 Real_:=TRNLRealNetwork.Create(Instance);
 RandomGenerator:=TRNLRandomGenerator.Create;
 Store:=TRNLX509TrustStore.Create;
 try

  Host:='';
  Port:=DEFAULT_PORT;
  CountRoots:=0;
  Pinned:=false;
  Protocols:='http/1.1';
  Path:='/';
  FillChar(Roots,SizeOf(Roots),#0);

  for Index:=1 to ParamCount do begin
   Argument:=ParamStr(Index);
   if Copy(Argument,1,7)='--root=' then begin
    LoadRoot(Copy(Argument,8,MaxInt));
   end else if Copy(Argument,1,6)='--pin=' then begin
    LoadPin(Copy(Argument,7,MaxInt));
   end else if Copy(Argument,1,7)='--alpn=' then begin
    Protocols:=TRNLRawByteString(Copy(Argument,8,MaxInt));
   end else if Copy(Argument,1,7)='--path=' then begin
    Path:=TRNLRawByteString(Copy(Argument,8,MaxInt));
   end else if Host='' then begin
    Host:=Argument;
   end else begin
    Port:=StrToIntDef(Argument,DEFAULT_PORT);
   end;
  end;

  if Host='' then begin
   writeln('usage: tlsprobe [--root=root.der ...] [--pin=sha256hex] [--alpn=list] [--path=/] host [port]');
   Halt(2);
  end;

  if not Pinned then begin
   Clock:=DateTimeToUnix(Now,false);
   if CountRoots=0 then begin
    // No root named: the operating system's own, which is what a browser would trust
    Store.AddSystemRoots;
    writeln('  ',Store.Count,' root(s) from the system store');
    Verification.InitializeChain(TRNLRawByteString(Host),Store,Clock);
   end else begin
    Verification.InitializeChain(TRNLRawByteString(Host),Roots,CountRoots,Clock);
   end;
  end;

  writeln(Host,':',Port);
  if Probe(TRNLRawByteString(Host),Port) then begin
   writeln('OK');
  end else begin
   writeln('FAILED');
   ExitCode:=1;
  end;

 finally
  FreeAndNil(Store);
  FreeAndNil(RandomGenerator);
  FreeAndNil(Real_);
  FreeAndNil(Instance);
 end;

end.
