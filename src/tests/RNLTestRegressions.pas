(******************************************************************************
 *                          RNL REGRESSION TESTS                              *
 ******************************************************************************
 *                        Version 2026-07-27-00-00-0000                       *
 ******************************************************************************
 *                                                                            *
 * Regression tests around the robustness of the host service loop.           *
 *                                                                            *
 * They all share one theme: none of the situations tested here can occur at  *
 * all on TRNLVirtualNetwork, which has neither a MTU nor a send buffer which *
 * could ever fill up, and whose Send basically always succeeds. On a real    *
 * network they happen routinely instead, which is why they need a dedicated  *
 * fault injecting network to be testable in the first place.                 *
 *                                                                            *
 ******************************************************************************)
unit RNLTestRegressions;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}
{$ifdef MSWINDOWS}
 {$define Windows}
{$endif}

interface

uses SysUtils,
{$ifndef fpc}
     System.IOUtils,
{$endif}
     Classes,
     SyncObjs,
     TypInfo,
     RNL,
     RNLTestFramework,
     RNLTestNetworkFaultInjector,
     RNLTestHostPair,
     RNLTestSTUNServer,
     RNLTestNATNetwork,
     RNLTestTURNServer,
     RNLTestNetworkBottleneck,
     RNLTestTransport,
     RNLTestCertificates,
     RNLTestAESGCMVectors,
     RNLTestRSAVectors,
     RNLTestRealChains,
     RNLTestDTLSServer,
     RNLTestTLSServer,
     RNLTestHTTPServer;

procedure RunRegressionTests;

implementation

const PROBABILITY_ALWAYS=TRNLUInt32($ffffffff);
      PROBABILITY_TWENTY_FIVE_PERCENT=TRNLUInt32(TRNLUInt64($ffffffff)*25 div 100);
      PROBABILITY_THIRTY_PERCENT=TRNLUInt32(TRNLUInt64($ffffffff)*30 div 100);

      TEST_MESSAGE_PREFIX='RNLRegressionTestMessage';

{$if defined(Windows)}
// Declared locally rather than by pulling the whole Windows unit into this test unit.
// GetProcessHandleCount is not present in every version of the FreePascal and Delphi Windows
// units anyway, and wine implements it, which is what makes this measurable from a non Windows
// machine as well.
function GetCurrentProcess:THandle; stdcall;
         external 'kernel32.dll' name 'GetCurrentProcess';
function GetProcessHandleCount(hProcess:THandle;var pdwHandleCount:TRNLUInt32):LongBool; stdcall;
         external 'kernel32.dll' name 'GetProcessHandleCount';
{$ifend}

type TRNLTestInterrupterThread=class(TThread)
      private
       fHost:TRNLHost;
       fDelayMilliseconds:TRNLInt64;
      protected
       procedure Execute; override;
      public
       constructor Create(const aHost:TRNLHost;const aDelayMilliseconds:TRNLInt64); reintroduce;
     end;

constructor TRNLTestInterrupterThread.Create(const aHost:TRNLHost;const aDelayMilliseconds:TRNLInt64);
begin
 fHost:=aHost;
 fDelayMilliseconds:=aDelayMilliseconds;
 FreeOnTerminate:=false;
 inherited Create(false);
end;

procedure TRNLTestInterrupterThread.Execute;
begin
 Sleep(fDelayMilliseconds);
 if not Terminated then begin
  fHost.Interrupt;
 end;
end;

// A payload large enough that every single message needs its own datagram, so that a
// configured packet loss really does hit individual messages instead of a single datagram
// which happens to carry all of them at once
// The byte offset of a field inside its handshake packet, taken from the record itself rather
// than written out as a number, so that a change of the packet layout carries over on its own
function HandshakeFieldOffset(const aPacket;const aField):TRNLSizeUInt;
begin
 result:=TRNLSizeUInt(TRNLPtrUInt(TRNLPointer(@aField))-TRNLPtrUInt(TRNLPointer(@aPacket)));
end;

function HandshakePacketType(const aType:TRNLProtocolHandshakePacketType):TRNLUInt8;
begin
 result:=TRNLUInt8(TRNLInt32(aType));
end;

function TestMessageText(const aIndex:TRNLSizeInt;const aPaddingSize:TRNLSizeInt=0):TRNLRawByteString;
begin
 result:=TEST_MESSAGE_PREFIX+TRNLRawByteString(IntToStr(aIndex));
 if aPaddingSize>length(result) then begin
  result:=result+TRNLRawByteString(StringOfChar('.',aPaddingSize-length(result)));
 end;
end;

// ---------------------------------------------------------------------------------------
// Retransmission timeout configuration
// ---------------------------------------------------------------------------------------

// Every outgoing reliable block packet gets an initial retransmission timeout, derived from
// the smoothed round trip time, plus a ceiling for the exponential backoff. Both values are
// clamped by one of the two host constant pairs, and it matters a lot which pair clamps
// which value: if the ceiling ends up below the initial timeout, then the very first
// retransmission is delayed all the way up to the ceiling range, and the backoff can never
// grow either, because every doubling gets clamped straight back down again.
procedure TestRetransmissionTimeoutConfigurationIsConsistent;
var Instance:TRNLInstance;
    Network:TRNLNetwork;
    Host:TRNLHost;
begin

 TestBegin('retransmission timeout configuration is consistent');
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    Host:=TRNLHost.Create(Instance,Network);
    try

     Info('MinimumRetransmissionTimeout      = '+TRNLRawByteString(IntToStr(Host.MinimumRetransmissionTimeout)));
     Info('MaximumRetransmissionTimeout      = '+TRNLRawByteString(IntToStr(Host.MaximumRetransmissionTimeout)));
     Info('MinimumRetransmissionTimeoutLimit = '+TRNLRawByteString(IntToStr(Host.MinimumRetransmissionTimeoutLimit)));
     Info('MaximumRetransmissionTimeoutLimit = '+TRNLRawByteString(IntToStr(Host.MaximumRetransmissionTimeoutLimit)));

     Check(Host.MinimumRetransmissionTimeoutLimit<=Host.MaximumRetransmissionTimeoutLimit,
           'the initial retransmission timeout range must not be inverted');

     Check(Host.MinimumRetransmissionTimeout<=Host.MaximumRetransmissionTimeout,
           'the backoff ceiling range must not be inverted');

     Check(Host.MaximumRetransmissionTimeoutLimit<=Host.MinimumRetransmissionTimeout,
           'the whole initial retransmission timeout range must lie at or below the backoff ceiling range, '+
           'otherwise the first retransmission is delayed by the ceiling and the backoff can never grow');

     // A first retransmission must not take seconds, otherwise a single lost reliable block
     // packet burns most of the connection timeout, while the keep alive pings are
     // suppressed for exactly as long, because an unacknowledged block packet suppresses them
     CheckAtMostInt64(Host.MaximumRetransmissionTimeoutLimit,Host.ConnectionTimeout div 4,
                      'the initial retransmission timeout must stay well below the connection timeout');

    finally
     FreeAndNil(Host);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Socket level error classification
// ---------------------------------------------------------------------------------------

// A socket which does not accept a datagram right now is an everyday occurrence on a real
// network, and from the protocol point of view indistinguishable from ordinary packet loss.
// It must therefore never terminate the host service loop, which would take down every
// other peer of that host along with it.
procedure TestSoftSendFailuresDoNotTerminateHost;
const COUNT_MESSAGES=10;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('soft send failures do not terminate the host');
 Watchdog:=TRNLTestWatchdog.Create('soft send failures',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     FaultInjector.SoftSendFailureProbabilityFactor:=PROBABILITY_THIRTY_PERCENT;

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(15000),'the handshake must survive 30 percent soft send failures') then begin
       exit;
      end;

      for Index:=1 to COUNT_MESSAGES do begin
       HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,600));
      end;

      if not Check(HostPair.PumpUntilServerReceived(COUNT_MESSAGES,30000,ElapsedMilliseconds),
                   'the host service loop must not report an error because of soft send failures') then begin
       exit;
      end;

      Info('soft send failures injected: '+TRNLRawByteString(IntToStr(FaultInjector.CountSoftSendFailures)));
      Info('host counted soft send failures: '+TRNLRawByteString(IntToStr(HostPair.Client.TotalSoftSendFailures+HostPair.Server.TotalSoftSendFailures)));
      Info('elapsed: '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      CheckAtLeastInt64(FaultInjector.CountSoftSendFailures,1,
                        'the test must actually have injected soft send failures, otherwise it tests nothing');

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,COUNT_MESSAGES,
                       'all reliable messages must arrive despite the soft send failures');

      CheckEqualsInt64(TRNLInt64(HostPair.Client.TotalHardSendFailures+HostPair.Server.TotalHardSendFailures),0,
                       'no soft send failure may be misreported as a hard one');

      CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                       'the connection must not drop because of soft send failures');

      if HostPair.ServerReceivedMessages.Count=COUNT_MESSAGES then begin
       for Index:=1 to COUNT_MESSAGES do begin
        CheckEqualsRawByteString(TRNLRawByteString(HostPair.ServerReceivedMessages[Index-1]),
                                 TestMessageText(Index,600),
                                 'reliable ordered message '+TRNLRawByteString(IntToStr(Index))+' must arrive in order and intact');
       end;
      end;

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// A hard send failure really is unrecoverable and must still be reported, so that making
// the transient conditions non fatal does not end up swallowing everything
procedure TestHardSendFailureTerminatesHost;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    SawError:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a hard send failure is still reported as a host error');
 Watchdog:=TRNLTestWatchdog.Create('hard send failure',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed without any injected faults') then begin
       exit;
      end;

      // Only now, so that the handshake itself stays unaffected
      FaultInjector.HardSendFailureProbabilityFactor:=PROBABILITY_ALWAYS;

      for Index:=1 to 4 do begin
       HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index));
      end;

      SawError:=not HostPair.Pump(3000);

      Info('hard send failures injected: '+TRNLRawByteString(IntToStr(FaultInjector.CountHardSendFailures)));
      Info('host counted hard send failures: '+TRNLRawByteString(IntToStr(HostPair.Client.TotalHardSendFailures+HostPair.Server.TotalHardSendFailures)));

      Check(SawError,'a hard send failure must still terminate the host service loop with an error');

      CheckAtLeastInt64(TRNLInt64(HostPair.Client.TotalHardSendFailures+HostPair.Server.TotalHardSendFailures),1,
                        'the host must have counted the hard send failure');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// A datagram above the path MTU makes a real socket fail with EMSGSIZE, which is a soft
// failure. It must neither terminate the host nor permanently wedge the reliable channel,
// so that the transfer recovers on its own as soon as the datagram fits again.
procedure TestOversizedDatagramsDoNotTerminateHost;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    Payload:TRNLRawByteString;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('oversized datagrams do not terminate the host and recover afterwards');
 Watchdog:=TRNLTestWatchdog.Create('oversized datagrams',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed without any injected faults') then begin
       exit;
      end;

      // Small enough to reject the data carrying datagrams, but large enough to let the
      // keep alive traffic through, which is exactly the asymmetric situation a shrinking
      // path MTU produces
      FaultInjector.MaximumDatagramSize:=120;

      Payload:=TRNLRawByteString(StringOfChar('X',400));

      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(Payload);

      if not Check(HostPair.Pump(2000),'oversized datagrams must not terminate the host service loop') then begin
       exit;
      end;

      Info('oversized datagrams rejected: '+TRNLRawByteString(IntToStr(FaultInjector.CountOversizedDatagrams)));

      CheckAtLeastInt64(FaultInjector.CountOversizedDatagrams,1,
                        'the test must actually have rejected oversized datagrams');

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,0,
                       'the oversized message can not have arrived while the limit is in place');

      // Now lift the limit again, the reliable layer has to recover all by itself
      FaultInjector.MaximumDatagramSize:=0;

      if not Check(HostPair.PumpUntilServerReceived(1,10000,ElapsedMilliseconds),
                   'the host service loop must stay alive while recovering') then begin
       exit;
      end;

      Info('recovery took '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      if CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                          'the reliable message must arrive once the datagrams fit again') then begin
       CheckEqualsRawByteString(TRNLRawByteString(HostPair.ServerReceivedMessages[0]),Payload,
                                'the recovered message must be intact');
      end;

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// A connectionless UDP socket reports a whole range of transient conditions on receive, from
// EWOULDBLOCK over EINTR up to the ICMP induced ECONNRESET, ECONNREFUSED and EHOSTUNREACH
// family, which gets queued onto the socket for a previously sent datagram. None of them
// justifies taking down the host.
procedure TestSoftReceiveFailuresDoNotTerminateHost;
const COUNT_MESSAGES=10;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('soft receive failures do not terminate the host');
 Watchdog:=TRNLTestWatchdog.Create('soft receive failures',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     FaultInjector.SoftReceiveFailureProbabilityFactor:=PROBABILITY_THIRTY_PERCENT;

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(15000),'the handshake must survive 30 percent soft receive failures') then begin
       exit;
      end;

      for Index:=1 to COUNT_MESSAGES do begin
       HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,600));
      end;

      if not Check(HostPair.PumpUntilServerReceived(COUNT_MESSAGES,30000,ElapsedMilliseconds),
                   'the host service loop must not report an error because of soft receive failures') then begin
       exit;
      end;

      Info('soft receive failures injected: '+TRNLRawByteString(IntToStr(FaultInjector.CountSoftReceiveFailures)));
      Info('elapsed: '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      CheckAtLeastInt64(FaultInjector.CountSoftReceiveFailures,1,
                        'the test must actually have injected soft receive failures');

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,COUNT_MESSAGES,
                       'all reliable messages must arrive despite the soft receive failures');

      CheckEqualsInt64(TRNLInt64(HostPair.Client.TotalHardReceiveFailures+HostPair.Server.TotalHardReceiveFailures),0,
                       'no soft receive failure may be misreported as a hard one');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// The two tests above drive the host through a fault injecting network, which means they
// assert the contract of the host towards its network implementation, but they can not
// assert the error classification inside TRNLRealNetwork itself, since that is exactly the
// layer they replace.
//
// This test therefore goes straight at TRNLRealNetwork with real sockets and provokes the
// two cases which actually matter and which really can be provoked deterministically:
//
//   A connected UDP socket whose counter port is closed gets an ICMP port unreachable, which
//   the kernel queues onto the socket and reports on the next receive. That is a transient
//   per destination condition, and it must not be reported as a broken socket.
//
//   An invalid socket handle in contrast really is unrecoverable and has to stay a hard
//   error, otherwise a host would spin on it forever instead of giving up.
procedure TestRealSocketReportsItsBoundAddress;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Socket:TRNLSocket;
    Address,BoundAddress:TRNLAddress;
    Watchdog:TRNLTestWatchdog;

 // A known address has to come back as text, and the call has to say so
 procedure CheckAddressRendersAsText;
 var Loopback:TRNLAddress;
     Text_:array[0..63] of AnsiChar;
     Rendered:TRNLRawByteString;
     Said:boolean;
 begin
  FillChar(Loopback,SizeOf(TRNLAddress),#0);
  if not Check(Network.AddressSetHost(Loopback,'127.0.0.1'),'the loopback address resolves') then begin
   exit;
  end;
  FillChar(Text_,SizeOf(Text_),#0);
  Said:=Network.AddressGetHostIP(Loopback,Text_,SizeOf(Text_));
  Rendered:=TRNLRawByteString(Text_);
  Info('rendered as "'+Rendered+'"');
  // The buffer is checked as well as the verdict, so that the two cannot be confused: the whole
  // defect was a right answer reported as a failure
  Check(Pos(TRNLRawByteString('127.0.0.1'),Rendered)>0,
        'the address has to be written into the buffer');
  Check(Said,'and the call has to report that it succeeded, since getnameinfo returns zero for '+
             'success and not for failure');
 end;

begin

 TestBegin('a real socket reports the address it was bound to');
 Watchdog:=TRNLTestWatchdog.Create('real socket bound address',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLRealNetwork.Create(Instance);
   try

    Socket:=Network.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
    if not Check(Socket<>RNL_SOCKET_NULL,'a datagram socket can be created') then begin
     exit;
    end;
    try

     // Port zero, so the system picks one. Asking afterwards which one it picked is the only way to
     // find out, and it is what a host bound to RNL_HOST_ANY does in Start and what gathering
     // candidates depends on entirely.
     FillChar(Address,SizeOf(TRNLAddress),#0);
     Address.Host:=RNL_HOST_ANY;
     Address.Port:=0;
     if not Check(Network.SocketBind(Socket,@Address,RNL_IPV4),'and bound to any address') then begin
      exit;
     end;

     FillChar(BoundAddress,SizeOf(TRNLAddress),#0);

     // This is the whole test. On Windows the call used to fill in the address and then report
     // failure anyway, so every caller threw the answer away: a host never learned its own port,
     // and candidate gathering came up empty. It cost nothing to find on Linux, because there the
     // very same function returned true all along.
     if not Check(Network.SocketGetAddress(Socket,BoundAddress,RNL_IPV4),
                  'and asking for the bound address has to succeed') then begin
      exit;
     end;

     Info('bound to port '+TRNLRawByteString(IntToStr(BoundAddress.Port)));

     CheckAtLeastInt64(BoundAddress.Port,1,
                       'and it has to report the port the system really handed out, not zero');

     // The same defect once more, in the neighboring function, and found the same way: by an
     // application believing the answer. AddressGetHost read getnameinfo(..)<>0, and getnameinfo
     // returns zero on success like getaddrinfo does, so the result was the exact opposite of the
     // truth in all three branches. Nothing inside RNL noticed, because the buffer is filled either
     // way and the only callers are decorators which pass the result on without looking at it.
     CheckAddressRendersAsText;

    finally
     Network.SocketDestroy(Socket);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// Resolving a name has to be able to say which kind of address it wants back.
//
// Left to itself the resolver hands out v6 first on a machine that has both, which is the right answer
// for reaching something and the wrong one for asking a STUN server what this side looks like from
// outside: a mapping belongs to one family, v6 is usually not translated at all, and so the v4 mapping -
// the only one that gets a peer through a NAT - was never learned. Every socket call here has taken a
// family since the beginning; this one did not, and that was the whole gap.
//
// Numeric addresses throughout, so nothing here depends on a resolver, a hosts file or a network.
procedure TestAddressResolutionHonorsTheAskedFamily;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Address:TRNLAddress;
    HasIPV6:boolean;
begin

 TestBegin('resolving an address honors the family it was asked for');
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLRealNetwork.Create(Instance);
   try

    // Asking for nothing in particular is what every caller before this did, and it has to keep
    // working exactly as it did
    FillChar(Address,SizeOf(TRNLAddress),#0);
    Check(Network.AddressSetHost(Address,'127.0.0.1'),
          'a name with no family asked for resolves, the way it always has');

    FillChar(Address,SizeOf(TRNLAddress),#0);
    if Check(Network.AddressSetHost(Address,'127.0.0.1',RNL_IPV4),
             'and asking for the family it actually is resolves too') then begin
     CheckEqualsInt64(Address.GetAddressFamily,RNL_IPV4,
                      'and what comes back has to be in that family');
    end;

    // The half that matters. Answered from the wrong family this would look like a working STUN
    // server reporting an address nothing can be reached at.
    FillChar(Address,SizeOf(TRNLAddress),#0);
    Check(not Network.AddressSetHost(Address,'127.0.0.1',RNL_IPV6),
          'and a v4 address asked for as v6 has to fail rather than come back as something else');

    // Only if this machine has v6 at all, since AI_ADDRCONFIG rightly refuses a family there is no
    // address in and a test must not fail over how the machine under it is connected
    FillChar(Address,SizeOf(TRNLAddress),#0);
    HasIPV6:=Network.AddressSetHost(Address,'::1',RNL_IPV6);
    Info('this machine resolves v6: '+TRNLRawByteString(BoolToStr(HasIPV6,true)));
    if HasIPV6 then begin
     CheckEqualsInt64(Address.GetAddressFamily,RNL_IPV6,
                      'and a v6 address asked for as v6 comes back in that family');
     FillChar(Address,SizeOf(TRNLAddress),#0);
     Check(not Network.AddressSetHost(Address,'::1',RNL_IPV4),
           'and the same address asked for as v4 has to fail, the other way round');
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  TestEnd;
 end;

end;

procedure TestRealSocketReceiveErrorClassification;
const CLOSED_PORT=19387;
      COUNT_ATTEMPTS=200;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Socket:TRNLSocket;
    Address:TRNLAddress;
    Payload:array[0..15] of TRNLUInt8;
    Buffer:array[0..1023] of TRNLUInt8;
    Index,ReceiveResult,CountNegativeResults:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('real socket receive errors are classified correctly');
 Watchdog:=TRNLTestWatchdog.Create('real socket receive errors',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLRealNetwork.Create(Instance);
   try

    // An invalid socket handle has to stay a hard error
    ReceiveResult:=Network.Receive(TRNLSocket(High(TRNLInt32)),nil,Buffer,SizeOf(Buffer),RNL_IPV4);
    Info('receive on an invalid socket handle returned '+TRNLRawByteString(IntToStr(ReceiveResult)));
    CheckAtMostInt64(ReceiveResult,-1,
                     'a receive on an invalid socket handle must be reported as a hard error');

    Socket:=Network.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);

    if not Check(Socket<>RNL_SOCKET_NULL,'a real UDP socket must be creatable') then begin
     exit;
    end;

    try

     Network.SocketSetOption(Socket,RNL_SOCKET_OPTION_NONBLOCK,1);

     Network.AddressSetHost(Address,'127.0.0.1');
     Address.Port:=CLOSED_PORT;

     // Connecting is what makes the kernel report ICMP errors of this destination back to
     // this socket in the first place
     if not Check(Network.SocketConnect(Socket,Address,RNL_IPV4),
                  'a real UDP socket must be connectable to a closed local port') then begin
      exit;
     end;

     FillChar(Payload,SizeOf(Payload),#$5a);

     CountNegativeResults:=0;

     for Index:=1 to COUNT_ATTEMPTS do begin

      Network.Send(Socket,nil,Payload,SizeOf(Payload),RNL_IPV4);

      ReceiveResult:=Network.Receive(Socket,nil,Buffer,SizeOf(Buffer),RNL_IPV4);

      if ReceiveResult<0 then begin
       inc(CountNegativeResults);
      end;

      Sleep(1);

     end;

     Info(TRNLRawByteString(IntToStr(CountNegativeResults))+' of '+
          TRNLRawByteString(IntToStr(COUNT_ATTEMPTS))+
          ' receive(s) on a connected socket with a closed counter port reported a hard error');

     CheckEqualsInt64(CountNegativeResults,0,
                      'an ICMP induced error of one destination must not be reported as a broken socket, '+
                      'because that would terminate the whole host service loop over a single unreachable peer');

    finally
     Network.SocketDestroy(Socket);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Retransmission behavior
// ---------------------------------------------------------------------------------------

// Exactly one datagram of exactly known content gets lost, so that the measured time is the
// cost of recovering from a single loss and nothing else.
//
// This is the sharpest available assertion on the initial retransmission timeout. Measuring
// the total duration of a bulk transfer under heavy loss would not do, because there the
// backoff dominates, and a configuration with a far too large initial timeout but no working
// backoff at all can easily come out faster than a correct one.
//
// The initial retransmission timeout also has a second, much less obvious job: an
// unacknowledged reliable block packet suppresses the keep alive pings for as long as it is
// outstanding. An initial timeout in the seconds range therefore does not just delay the
// payload, it also blinds the liveness detection of the connection for that whole time, and
// with a connection timeout of ten seconds that gets dangerous quickly.
procedure TestSingleLostReliablePacketIsRecoveredQuickly;
const MESSAGE_PADDING_SIZE=600;
      // Well above the small keep alive and acknowledgement datagrams, so that the drop
      // targets the payload carrying datagram
      DROP_MINIMUM_DATAGRAM_SIZE=400;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    Payload:TRNLRawByteString;
    ElapsedMilliseconds,TimeBudgetMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a single lost reliable packet is recovered quickly');
 Watchdog:=TRNLTestWatchdog.Create('single lost reliable packet',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed without any injected faults') then begin
       exit;
      end;

      // The recovery may take at most the upper end of the initial retransmission timeout
      // range plus a generous allowance for the round trip and for the service loop
      // granularity of this test
      TimeBudgetMilliseconds:=HostPair.Client.MaximumRetransmissionTimeoutLimit+1000;

      Info('initial retransmission timeout range: '+
           TRNLRawByteString(IntToStr(HostPair.Client.MinimumRetransmissionTimeoutLimit))+' .. '+
           TRNLRawByteString(IntToStr(HostPair.Client.MaximumRetransmissionTimeoutLimit))+' ms');
      Info('time budget: '+TRNLRawByteString(IntToStr(TimeBudgetMilliseconds))+' ms');

      FaultInjector.DropNextOutgoingDatagrams(1,DROP_MINIMUM_DATAGRAM_SIZE);

      Payload:=TestMessageText(1,MESSAGE_PADDING_SIZE);

      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(Payload);

      if not Check(HostPair.PumpUntilServerReceived(1,30000,ElapsedMilliseconds),
                   'the host service loop must stay alive') then begin
       exit;
      end;

      Info('datagrams deterministically dropped: '+TRNLRawByteString(IntToStr(FaultInjector.CountDeterministicallyDroppedDatagrams)));
      Info('recovery of one lost reliable packet took '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      if not CheckEqualsInt64(FaultInjector.CountDeterministicallyDroppedDatagrams,1,
                              'the test must actually have dropped exactly one datagram') then begin
       exit;
      end;

      if not CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                              'the lost reliable message must be retransmitted and arrive') then begin
       exit;
      end;

      CheckEqualsRawByteString(TRNLRawByteString(HostPair.ServerReceivedMessages[0]),Payload,
                               'the retransmitted message must be intact');

      CheckAtMostInt64(ElapsedMilliseconds,TimeBudgetMilliseconds,
                       'the initial retransmission timeout must come from the measured round trip time '+
                       'and not from the backoff ceiling');

      CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                       'a single lost packet must not drop the connection');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// The bulk counterpart: the payload size and the message count are chosen so that every
// message needs its own datagram, and losing several of them is a practical certainty at
// 25 percent loss in both directions.
//
// What this test asserts is that everything arrives, in order, intact, and without the
// connection dropping along the way. The time budget is deliberately generous and only
// catches a true collapse, for two reasons: under loss the exponential backoff dominates the
// total duration, so the spread between runs is naturally large, and a configuration with a
// far too large initial retransmission timeout but no working backoff at all can easily come
// out faster here than a correct one. Pinning down the initial retransmission timeout is the
// job of the single loss test above, which can do it deterministically.
procedure TestReliableTransferUnderPacketLossIsTimely;
const COUNT_MESSAGES=30;
      MESSAGE_PADDING_SIZE=600;
      TIME_BUDGET_MILLISECONDS=60000;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    Simulator:TRNLNetworkInterferenceSimulator;
    HostPair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('reliable transfer under packet loss completes in time');
 Watchdog:=TRNLTestWatchdog.Create('reliable transfer under packet loss',240000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    Simulator:=TRNLNetworkInterferenceSimulator.Create(Instance,VirtualNetwork);
    try

     Simulator.SimulatedIncomingPacketLossProbabilityFactor:=PROBABILITY_TWENTY_FIVE_PERCENT;
     Simulator.SimulatedOutgoingPacketLossProbabilityFactor:=PROBABILITY_TWENTY_FIVE_PERCENT;

     HostPair:=TRNLTestHostPair.Create(Instance,Simulator);
     try

      if not Check(HostPair.Connect(20000),'the handshake must survive 25 percent packet loss') then begin
       exit;
      end;

      for Index:=1 to COUNT_MESSAGES do begin
       HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,MESSAGE_PADDING_SIZE));
      end;

      if not Check(HostPair.PumpUntilServerReceived(COUNT_MESSAGES,120000,ElapsedMilliseconds),
                   'the host service loop must stay alive under packet loss') then begin
       exit;
      end;

      Info('transfer of '+TRNLRawByteString(IntToStr(COUNT_MESSAGES))+
           ' reliable messages of '+TRNLRawByteString(IntToStr(MESSAGE_PADDING_SIZE))+
           ' bytes each under 25 percent loss took '+
           TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      if not CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,COUNT_MESSAGES,
                              'all reliable messages must arrive under packet loss') then begin
       exit;
      end;

      CheckAtMostInt64(ElapsedMilliseconds,TIME_BUDGET_MILLISECONDS,
                       'a bulk reliable transfer under heavy packet loss must still make steady progress');

      CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                       'the connection must not drop under 25 percent packet loss');

      CheckEqualsInt64(HostPair.CountClientDisconnectEvents,0,
                       'the connection must not drop under 25 percent packet loss');

      for Index:=1 to COUNT_MESSAGES do begin
       CheckEqualsRawByteString(TRNLRawByteString(HostPair.ServerReceivedMessages[Index-1]),
                                TestMessageText(Index,MESSAGE_PADDING_SIZE),
                                'reliable ordered message '+TRNLRawByteString(IntToStr(Index))+' must arrive in order and intact');
      end;

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(Simulator);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Bandwidth limits
// ---------------------------------------------------------------------------------------

// A new bandwidth limit has to reach the counter side and has to be acknowledged there, so
// that the periodic resending stops again. If the announcement never goes out, then the
// acknowledgement never arrives either, the pending flag is never cleared, and a fresh block
// packet is produced over and over again for the whole lifetime of the peer.
procedure TestBandwidthLimitsReachCounterSide;
const SERVER_INCOMING_BANDWIDTH_LIMIT=8000000;
      SERVER_OUTGOING_BANDWIDTH_LIMIT=4000000;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('bandwidth limits reach the counter side and stop being resent');
 Watchdog:=TRNLTestWatchdog.Create('bandwidth limits',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    HostPair:=TRNLTestHostPair.Create(Instance,VirtualNetwork);
    try

     if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
      exit;
     end;

     CheckEqualsInt64(HostPair.CountClientBandwidthLimitsEvents,0,
                      'no bandwidth limits event may have arrived before any limit was set');

     HostPair.Server.IncomingBandwidthLimit:=SERVER_INCOMING_BANDWIDTH_LIMIT;
     HostPair.Server.OutgoingBandwidthLimit:=SERVER_OUTGOING_BANDWIDTH_LIMIT;

     if not Check(HostPair.Pump(2000),'the host service loop must stay alive') then begin
      exit;
     end;

     Info('client bandwidth limits events: '+TRNLRawByteString(IntToStr(HostPair.CountClientBandwidthLimitsEvents)));
     Info('client peer RemoteIncomingBandwidthLimit = '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.RemoteIncomingBandwidthLimit)));
     Info('client peer RemoteOutgoingBandwidthLimit = '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.RemoteOutgoingBandwidthLimit)));

     CheckAtLeastInt64(HostPair.CountClientBandwidthLimitsEvents,1,
                       'the client must be informed about the new bandwidth limits of the server');

     CheckEqualsInt64(HostPair.ClientPeer.RemoteIncomingBandwidthLimit,SERVER_INCOMING_BANDWIDTH_LIMIT,
                      'the incoming bandwidth limit of the server must arrive at the client');

     CheckEqualsInt64(HostPair.ClientPeer.RemoteOutgoingBandwidthLimit,SERVER_OUTGOING_BANDWIDTH_LIMIT,
                      'the outgoing bandwidth limit of the server must arrive at the client');

     // The resending has to stop once the acknowledgement arrived, otherwise a fresh block
     // packet would keep being produced every PendingSendNewBandwidthLimitsSendTimeout
     if not Check(HostPair.Pump(1000),'the host service loop must stay alive') then begin
      exit;
     end;

     CheckEqualsInt64(HostPair.CountClientBandwidthLimitsEvents,1,
                      'the bandwidth limits must be acknowledged and therefore announced exactly once');

    finally
     FreeAndNil(HostPair);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// MTU probing
// ---------------------------------------------------------------------------------------

// The datagram size limit of the fault injector makes the MTU probing actually walk down
// through the known common MTU sizes, which is what happens on a real network, but which no
// simulator based test could produce before, since TRNLVirtualNetwork has no MTU at all and
// would therefore let the very first and largest probe succeed right away.
//
// The watchdog is the important part of this test: the outgoing MTU probe dispatching peeks
// a block packet, and every code path through it has to either dequeue that block packet or
// leave the loop, otherwise the next peek hands out the very same block packet again and the
// service thread spins forever. Without a watchdog such a defect just hangs the test process
// and reports nothing at all.
procedure TestMTUProbingTerminatesAndReportsAMTU;
const SIMULATED_PATH_MTU=1500;
      // TRNLHost sends a datagram of the MTU minus the assumed IP and UDP header sizes
      SIMULATED_MAXIMUM_DATAGRAM_SIZE=SIMULATED_PATH_MTU-(60+8);
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('MTU probing terminates and reports a MTU');
 Watchdog:=TRNLTestWatchdog.Create('MTU probing',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
       exit;
      end;

      FaultInjector.MaximumDatagramSize:=SIMULATED_MAXIMUM_DATAGRAM_SIZE;

      HostPair.ClientPeer.MTUProbe(3,40);

      if not Check(HostPair.PumpUntilClientMTUEvent(1,20000,ElapsedMilliseconds),
                   'MTU probing must not terminate the host service loop') then begin
       exit;
      end;

      Info('MTU probing took '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');
      Info('oversized MTU probes rejected: '+TRNLRawByteString(IntToStr(FaultInjector.CountOversizedDatagrams)));
      Info('client MTU events: '+TRNLRawByteString(IntToStr(HostPair.CountClientMTUEvents)));
      Info('negotiated client MTU: '+TRNLRawByteString(IntToStr(HostPair.LastClientMTU)));
      Info('negotiated server MTU: '+TRNLRawByteString(IntToStr(HostPair.LastServerMTU)));

      CheckAtLeastInt64(FaultInjector.CountOversizedDatagrams,1,
                        'the probing must actually have run into the simulated path MTU');

      CheckAtLeastInt64(HostPair.CountClientMTUEvents,1,
                        'the MTU probing must terminate and report a MTU');

      CheckAtMostInt64(HostPair.LastClientMTU,SIMULATED_PATH_MTU,
                       'the negotiated MTU must not exceed the simulated path MTU');

      CheckAtLeastInt64(HostPair.LastClientMTU,RNL_MINIMUM_MTU,
                        'the negotiated MTU must not fall below the minimum MTU');

      // The counter side has to end up with the very same MTU, otherwise one of the two
      // sides would keep building datagrams which the other side can never receive
      CheckEqualsInt64(HostPair.LastServerMTU,HostPair.LastClientMTU,
                       'both sides must agree on the negotiated MTU');

      CheckEqualsInt64(HostPair.CountClientDisconnectEvents,0,
                       'MTU probing must not drop the connection');

      // And the connection has to still work afterwards with the new MTU
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(1,600));

      if not Check(HostPair.PumpUntilServerReceived(1,10000,ElapsedMilliseconds),
                   'the host service loop must stay alive after MTU probing') then begin
       exit;
      end;

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                       'reliable messages must still get through after MTU probing');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Interruptible hosts
// ---------------------------------------------------------------------------------------

// An interruptible host waits on its sockets and on an additional event object at the same
// time. If the readiness of that event object is not actually checked, then every single
// wait, including every plain timeout, reports a service interrupt, so that Service returns
// RNL_HOST_SERVICE_STATUS_INTERRUPT on every single call and the application loop just
// busy-spins at full CPU load.
//
// This deliberately uses TRNLRealNetwork, because that is the only network implementation
// which goes through the platform specific poll and select code paths at all.
procedure TestInterruptibleHostBlocksUntilItsTimeout;
const SERVICE_TIMEOUT_MILLISECONDS=200;
      COUNT_ITERATIONS=5;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Host:TRNLHost;
    Event:TRNLHostEvent;
    Status:TRNLHostServiceStatus;
    Index,CountInterrupts,CountTimeouts:TRNLSizeInt;
    StartTime:TRNLTime;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('an interruptible host blocks until its timeout');
 Watchdog:=TRNLTestWatchdog.Create('interruptible blocking',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLRealNetwork.Create(Instance);
   try
    Host:=TRNLHost.Create(Instance,Network);
    try

     Host.Address.Host:=RNL_HOST_ANY;
     // An ephemeral port, so that this test can never collide with anything
     Host.Address.Port:=0;
     Host.Interruptible:=true;
     Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     if not Check(Host.Interruptible,'the host must be interruptible for this test') then begin
      exit;
     end;

     CountInterrupts:=0;
     CountTimeouts:=0;

     Event.Initialize;
     try

      StartTime:=Instance.Time;

      for Index:=1 to COUNT_ITERATIONS do begin
       Status:=Host.Service(Event,SERVICE_TIMEOUT_MILLISECONDS);
       Event.Free;
       case Status of
        RNL_HOST_SERVICE_STATUS_INTERRUPT:begin
         inc(CountInterrupts);
        end;
        RNL_HOST_SERVICE_STATUS_TIMEOUT:begin
         inc(CountTimeouts);
        end;
        else begin
         // An idle host must produce neither events nor errors here
        end;
       end;
      end;

      ElapsedMilliseconds:=TRNLTime.RelativeDifference(Instance.Time,StartTime);

     finally
      Event.Free;
     end;

     Info(TRNLRawByteString(IntToStr(COUNT_ITERATIONS))+' x Service(Event,'+
          TRNLRawByteString(IntToStr(SERVICE_TIMEOUT_MILLISECONDS))+') took '+
          TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms, '+
          TRNLRawByteString(IntToStr(CountTimeouts))+' timeout(s), '+
          TRNLRawByteString(IntToStr(CountInterrupts))+' interrupt(s)');

     CheckEqualsInt64(CountInterrupts,0,
                      'an idle interruptible host must not report a service interrupt without an actual Interrupt call');

     CheckEqualsInt64(CountTimeouts,COUNT_ITERATIONS,
                      'an idle interruptible host must report a timeout');

     // Proves that it really did block instead of returning immediately, with a generous
     // lower bound, so that a coarse system timer resolution can not make this flaky
     CheckAtLeastInt64(ElapsedMilliseconds,(SERVICE_TIMEOUT_MILLISECONDS*COUNT_ITERATIONS*3) div 4,
                       'the host must actually have blocked for its timeout instead of busy-spinning');

    finally
     FreeAndNil(Host);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// The counterpart of the test above: checking the readiness of the event object must not
// break the interrupt feature itself
procedure TestInterruptibleHostWakesUpOnInterrupt;
const SERVICE_TIMEOUT_MILLISECONDS=5000;
      INTERRUPT_DELAY_MILLISECONDS=150;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Host:TRNLHost;
    Event:TRNLHostEvent;
    Status:TRNLHostServiceStatus;
    StartTime:TRNLTime;
    ElapsedMilliseconds:TRNLInt64;
    Interrupter:TRNLTestInterrupterThread;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('an interruptible host wakes up on Interrupt');
 Watchdog:=TRNLTestWatchdog.Create('interruptible wake up',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLRealNetwork.Create(Instance);
   try
    Host:=TRNLHost.Create(Instance,Network);
    try

     Host.Address.Host:=RNL_HOST_ANY;
     Host.Address.Port:=0;
     Host.Interruptible:=true;
     Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     Interrupter:=TRNLTestInterrupterThread.Create(Host,INTERRUPT_DELAY_MILLISECONDS);
     try

      Event.Initialize;
      try
       StartTime:=Instance.Time;
       Status:=Host.Service(Event,SERVICE_TIMEOUT_MILLISECONDS);
       ElapsedMilliseconds:=TRNLTime.RelativeDifference(Instance.Time,StartTime);
      finally
       Event.Free;
      end;

      Info('Service returned after '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      Check(Status=RNL_HOST_SERVICE_STATUS_INTERRUPT,
            'Service must report a service interrupt after an Interrupt call');

      CheckAtMostInt64(ElapsedMilliseconds,SERVICE_TIMEOUT_MILLISECONDS div 2,
                       'Service must wake up on the Interrupt call well before its timeout');

     finally
      Interrupter.WaitFor;
      FreeAndNil(Interrupter);
     end;

    finally
     FreeAndNil(Host);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Test tooling correctness
// ---------------------------------------------------------------------------------------

// Every test which believes it exercises corrupted outgoing packets relies on this actually
// working, so it is worth an explicit test of its own
procedure TestOutgoingBitFlippingSimulationActuallyFlipsBits;
const COUNT_ROUNDS=20;
      PAYLOAD_SIZE=256;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    Simulator:TRNLNetworkInterferenceSimulator;
    SenderSocket,ReceiverSocket:TRNLSocket;
    SenderAddress,ReceiverAddress,FromAddress:TRNLAddress;
    SentPayload,ReceivedPayload:array[0..PAYLOAD_SIZE-1] of TRNLUInt8;
    Index,Round,CountFlipped,CountReceived,ReceivedLength:TRNLSizeInt;
begin

 TestBegin('the outgoing bit flipping simulation actually flips bits');
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    Simulator:=TRNLNetworkInterferenceSimulator.Create(Instance,VirtualNetwork);
    try

     Simulator.SimulatedOutgoingBitFlippingProbabilityFactor:=PROBABILITY_ALWAYS;
     Simulator.SimulatedOutgoingMinimumFlippingBits:=1;
     Simulator.SimulatedOutgoingMaximumFlippingBits:=4;

     SenderSocket:=Simulator.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
     ReceiverSocket:=Simulator.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);

     if not Check((SenderSocket<>RNL_SOCKET_NULL) and (ReceiverSocket<>RNL_SOCKET_NULL),
                  'both virtual sockets must be creatable') then begin
      exit;
     end;

     Simulator.AddressSetHost(SenderAddress,'127.0.0.1');
     SenderAddress.Port:=19001;

     Simulator.AddressSetHost(ReceiverAddress,'127.0.0.1');
     ReceiverAddress.Port:=19002;

     if not Check(Simulator.SocketBind(SenderSocket,@SenderAddress,RNL_IPV4) and
                  Simulator.SocketBind(ReceiverSocket,@ReceiverAddress,RNL_IPV4),
                  'both virtual sockets must be bindable') then begin
      exit;
     end;

     for Index:=0 to PAYLOAD_SIZE-1 do begin
      SentPayload[Index]:=TRNLUInt8(Index and $ff);
     end;

     CountFlipped:=0;
     CountReceived:=0;

     for Round:=1 to COUNT_ROUNDS do begin

      if Simulator.Send(SenderSocket,@ReceiverAddress,SentPayload,PAYLOAD_SIZE,RNL_IPV4)<>PAYLOAD_SIZE then begin
       continue;
      end;

      FillChar(ReceivedPayload,SizeOf(ReceivedPayload),#0);

      ReceivedLength:=Simulator.Receive(ReceiverSocket,@FromAddress,ReceivedPayload,PAYLOAD_SIZE,RNL_IPV4);

      if ReceivedLength<>PAYLOAD_SIZE then begin
       continue;
      end;

      inc(CountReceived);

      if not CompareMem(@SentPayload,@ReceivedPayload,PAYLOAD_SIZE) then begin
       inc(CountFlipped);
      end;

     end;

     Info(TRNLRawByteString(IntToStr(CountReceived))+' of '+TRNLRawByteString(IntToStr(COUNT_ROUNDS))+
          ' datagram(s) received, '+TRNLRawByteString(IntToStr(CountFlipped))+' of them corrupted');

     if not CheckEqualsInt64(CountReceived,COUNT_ROUNDS,
                             'every datagram must arrive, since no packet loss is configured') then begin
      exit;
     end;

     // Flipping one to four bits can in principle cancel itself out, so this deliberately
     // does not demand every single round
     CheckAtLeastInt64(CountFlipped,COUNT_ROUNDS-2,
                       'the configured outgoing bit flipping must actually corrupt the datagrams');

    finally
     FreeAndNil(Simulator);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  TestEnd;
 end;

end;


// ---------------------------------------------------------------------------------------
// Message size constraints
// ---------------------------------------------------------------------------------------

// A reliable message is split into block packets in one single dispatching round, so it has
// to fit into the send window as a whole. A message needing more block packets than the window
// has slots can therefore never be sent, no matter how long one waits.
//
// Such a message must not be allowed to sit at the head of the outgoing message queue, because
// it would take every later message on that channel down with it, and the result looks exactly
// like one dead channel on an otherwise perfectly healthy connection: no error, no event, no
// disconnect, the pings keep flowing, and the payload silently stops.
procedure TestOversizedReliableMessageDoesNotStallTheChannel;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    Channel:TRNLPeerReliableChannel;
    MaximumMessageSize:TRNLSizeUInt;
    Oversized,Payload:TRNLRawByteString;
    ElapsedMilliseconds:TRNLInt64;
    DroppedBefore:TRNLUInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('an oversized reliable message does not stall its channel');
 Watchdog:=TRNLTestWatchdog.Create('oversized reliable message',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    HostPair:=TRNLTestHostPair.Create(Instance,VirtualNetwork);
    try

     if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
      exit;
     end;

     Channel:=TRNLPeerReliableChannel(HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED]);

     MaximumMessageSize:=Channel.MaximumMessageSize;

     Info('peer MTU: '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.MTU)));
     Info('reliable channel window size: '+TRNLRawByteString(IntToStr(HostPair.Client.ReliableChannelBlockPacketWindowSize)));
     Info('reliable channel MaximumMessageSize: '+TRNLRawByteString(IntToStr(MaximumMessageSize)));
     Info('host MaximumMessageSize: '+TRNLRawByteString(IntToStr(HostPair.Client.MaximumMessageSize)));

     if not Check(MaximumMessageSize>0,'the channel must report a usable maximum message size') then begin
      exit;
     end;

     // The library wide limit is deliberately far above what a single window can carry, so an
     // application can ask for a message which is accepted by the one and impossible for the
     // other. That gap is exactly where the stall used to happen.
     Check(HostPair.Client.MaximumMessageSize>MaximumMessageSize,
           'this test only makes sense while the host wide message size limit is the larger one');

     DroppedBefore:=HostPair.Client.TotalDroppedOutgoingMessages;

     Oversized:=TRNLRawByteString(StringOfChar('O',MaximumMessageSize+1));
     Payload:=TestMessageText(1,600);

     // The oversized one first, so that it would be the head of the queue blocking the other
     Channel.SendMessageRawByteString(Oversized);
     Channel.SendMessageRawByteString(Payload);

     if not Check(HostPair.PumpUntilServerReceived(1,10000,ElapsedMilliseconds),
                  'the host service loop must stay alive') then begin
      exit;
     end;

     Info('messages dropped by the client: '+
          TRNLRawByteString(IntToStr(HostPair.Client.TotalDroppedOutgoingMessages-DroppedBefore)));
     Info('elapsed: '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

     CheckEqualsInt64(TRNLInt64(HostPair.Client.TotalDroppedOutgoingMessages-DroppedBefore),1,
                      'the oversized message must be dropped, and exactly once');

     if not CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                             'the message queued behind the oversized one must still get through') then begin
      exit;
     end;

     CheckEqualsRawByteString(TRNLRawByteString(HostPair.ServerReceivedMessages[0]),Payload,
                              'and it must arrive intact');

     // A message of exactly the reported maximum size has to be accepted, otherwise the
     // reported limit would be off by one and applications could not rely on it
     DroppedBefore:=HostPair.Client.TotalDroppedOutgoingMessages;

     Payload:=TRNLRawByteString(StringOfChar('M',MaximumMessageSize));

     Channel.SendMessageRawByteString(Payload);

     if not Check(HostPair.PumpUntilServerReceived(2,30000,ElapsedMilliseconds),
                  'the host service loop must stay alive') then begin
      exit;
     end;

     Info('a message of exactly MaximumMessageSize took '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

     CheckEqualsInt64(TRNLInt64(HostPair.Client.TotalDroppedOutgoingMessages-DroppedBefore),0,
                      'a message of exactly the reported maximum size must not be dropped');

     if CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,2,
                         'a message of exactly the reported maximum size must arrive') then begin
      CheckEqualsInt64(length(HostPair.ServerReceivedMessages[1]),TRNLInt64(MaximumMessageSize),
                       'and it must arrive complete');
     end;

    finally
     FreeAndNil(HostPair);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Keep alive independence
// ---------------------------------------------------------------------------------------

// The keep alive pings are the only liveness signal of an otherwise idle connection. If they
// are suppressed while any other traffic is pending, then their delivery depends on the
// correctness of the outgoing queues and of the unacknowledged block packet accounting, and any
// block packet stuck in a queue silently switches the liveness detection off.
//
// This reproduces exactly that situation: both sides have an unacknowledged reliable block
// packet outstanding, and the datagrams carrying it are too large for the simulated path, so
// its retransmissions never arrive either. Only the small ping and acknowledgement datagrams
// still fit. If the pings are gated on the pending traffic, then no datagram of any kind is
// exchanged any more and both sides run into their connection timeout.
procedure TestKeepAliveSurvivesOutstandingReliableBlockPackets;
const SMALL_DATAGRAM_LIMIT=400;
      MESSAGE_PADDING_SIZE=600;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    IdleMilliseconds,ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('keep alive survives outstanding reliable block packets');
 Watchdog:=TRNLTestWatchdog.Create('keep alive with pending traffic',180000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed without any injected faults') then begin
       exit;
      end;

      if not Check(assigned(HostPair.ServerPeer),'the server side peer must be known') then begin
       exit;
      end;

      // Well beyond the connection timeout, so that a suppressed keep alive really does show up
      IdleMilliseconds:=TRNLInt64(HostPair.Client.ConnectionTimeout)+(TRNLInt64(HostPair.Client.ConnectionTimeout) div 2);

      Info('connection timeout: '+TRNLRawByteString(IntToStr(HostPair.Client.ConnectionTimeout))+' ms');
      Info('idle period under test: '+TRNLRawByteString(IntToStr(IdleMilliseconds))+' ms');

      // Only the small keep alive and acknowledgement datagrams still fit through
      FaultInjector.MaximumDatagramSize:=SMALL_DATAGRAM_LIMIT;

      // Both directions, so that neither side can keep the other one warm with its own pings
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(1,MESSAGE_PADDING_SIZE));
      HostPair.ServerPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(2,MESSAGE_PADDING_SIZE));

      if not Check(HostPair.Pump(IdleMilliseconds),'the host service loop must stay alive') then begin
       exit;
      end;

      Info('oversized datagrams rejected: '+TRNLRawByteString(IntToStr(FaultInjector.CountOversizedDatagrams)));

      CheckAtLeastInt64(FaultInjector.CountOversizedDatagrams,1,
                        'the test must actually have blocked the payload carrying datagrams');

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,0,
                       'no payload can have arrived while its datagrams do not fit');

      CheckEqualsInt64(HostPair.ClientReceivedMessages.Count,0,
                       'no payload can have arrived while its datagrams do not fit');

      CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                       'the server must not drop the connection, the keep alive pings still fit through');

      CheckEqualsInt64(HostPair.CountClientDisconnectEvents,0,
                       'the client must not drop the connection, the keep alive pings still fit through');

      // And once the datagrams fit again, both pending messages have to arrive on their own
      FaultInjector.MaximumDatagramSize:=0;

      if not Check(HostPair.PumpUntilServerReceived(1,20000,ElapsedMilliseconds),
                   'the host service loop must stay alive while recovering') then begin
       exit;
      end;

      if not Check(HostPair.PumpUntilClientReceived(1,20000,ElapsedMilliseconds),
                   'the host service loop must stay alive while recovering') then begin
       exit;
      end;

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                       'the pending message towards the server must arrive after the recovery');

      CheckEqualsInt64(HostPair.ClientReceivedMessages.Count,1,
                       'the pending message towards the client must arrive after the recovery');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// MTU limits
// ---------------------------------------------------------------------------------------

// TRNLVirtualNetwork has no MTU whatsoever, so probing over it succeeds with the very first and
// largest probe size it is offered. That makes it the ideal way to check that the probing can
// not talk either side into an MTU outside of the range the library declares to support, no
// matter what the path would technically carry.
procedure TestMTUProbingStaysWithinTheDeclaredLimits;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('MTU probing stays within the declared limits');
 Watchdog:=TRNLTestWatchdog.Create('MTU probing limits',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    HostPair:=TRNLTestHostPair.Create(Instance,VirtualNetwork);
    try

     if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
      exit;
     end;

     Info('MTU before probing: '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.MTU)));

     HostPair.ClientPeer.MTUProbe(3,20);

     if not Check(HostPair.PumpUntilClientMTUEvent(1,20000,ElapsedMilliseconds),
                  'MTU probing must terminate') then begin
      exit;
     end;

     Info('MTU probing took '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');
     Info('client peer MTU after probing: '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.MTU)));
     Info('server peer MTU after probing: '+TRNLRawByteString(IntToStr(HostPair.ServerPeer.MTU)));
     Info('RNL_MINIMUM_MTU = '+TRNLRawByteString(IntToStr(RNL_MINIMUM_MTU))+
          ', RNL_MAXIMUM_MTU = '+TRNLRawByteString(IntToStr(RNL_MAXIMUM_MTU)));

     CheckAtLeastInt64(HostPair.ClientPeer.MTU,RNL_MINIMUM_MTU,
                       'the negotiated MTU must not fall below the declared minimum');

     CheckAtMostInt64(HostPair.ClientPeer.MTU,RNL_MAXIMUM_MTU,
                      'the negotiated MTU must not exceed the declared maximum, not even on a network without any MTU at all');

     CheckAtLeastInt64(HostPair.ServerPeer.MTU,RNL_MINIMUM_MTU,
                       'the negotiated MTU must not fall below the declared minimum on the responding side either');

     CheckAtMostInt64(HostPair.ServerPeer.MTU,RNL_MAXIMUM_MTU,
                      'the negotiated MTU must not exceed the declared maximum on the responding side either');

     CheckEqualsInt64(HostPair.ServerPeer.MTU,HostPair.ClientPeer.MTU,
                      'both sides must agree on the negotiated MTU');

     // And the connection has to still work with whatever was negotiated
     HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(1,600));

     if not Check(HostPair.PumpUntilServerReceived(1,10000,ElapsedMilliseconds),
                  'the host service loop must stay alive after probing') then begin
      exit;
     end;

     CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                      'reliable messages must still get through after probing');

    finally
     FreeAndNil(HostPair);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// A block packet is built for the MTU which was current at the time, and the MTU can shrink
// afterwards, for example because a second probing run found a smaller path. From that moment
// on such a block packet no longer fits into a datagram of the new MTU.
//
// It must not be allowed to block the outgoing queue of its peer, because that queue carries
// everything: the acknowledgements, the pongs and the disconnect blocks of that peer. One stuck
// block packet in there silences the whole connection without reporting anything anywhere.
procedure TestShrinkingMTUDoesNotBlockTheOutgoingQueue;
const LARGE_PATH_MTU=RNL_MAXIMUM_MTU;
      SMALL_PATH_MTU=RNL_MINIMUM_MTU;
      HEADER_ALLOWANCE=60+8;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    LargeMessage:TRNLRawByteString;
    ElapsedMilliseconds:TRNLInt64;
    MTUAfterGrowing:TRNLSizeUInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a shrinking MTU does not block the outgoing queue');
 Watchdog:=TRNLTestWatchdog.Create('shrinking MTU',180000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed without any injected faults') then begin
       exit;
      end;

      // First negotiate the largest MTU this library supports
      FaultInjector.MaximumDatagramSize:=LARGE_PATH_MTU-HEADER_ALLOWANCE;

      HostPair.ClientPeer.MTUProbe(3,20);

      if not Check(HostPair.PumpUntilClientMTUEvent(1,20000,ElapsedMilliseconds),
                   'the first MTU probing must terminate') then begin
       exit;
      end;

      MTUAfterGrowing:=HostPair.ClientPeer.MTU;

      Info('MTU after the first probing: '+TRNLRawByteString(IntToStr(MTUAfterGrowing)));

      if not Check(MTUAfterGrowing>SMALL_PATH_MTU,
                   'the first probing must have negotiated an MTU which can then actually shrink') then begin
       exit;
      end;

      // Now queue a message whose fragments are built for the large MTU, and make sure they
      // can not leave, so that they are still outstanding when the MTU shrinks
      FaultInjector.MaximumDatagramSize:=SMALL_PATH_MTU-HEADER_ALLOWANCE;

      LargeMessage:=TRNLRawByteString(StringOfChar('L',MTUAfterGrowing*3));

      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(LargeMessage);

      if not Check(HostPair.Pump(500),'the host service loop must stay alive') then begin
       exit;
      end;

      // And shrink the MTU underneath those already constructed block packets
      HostPair.ClientPeer.MTUProbe(3,20);

      if not Check(HostPair.Pump(5000),'the second MTU probing must not terminate the host service loop') then begin
       exit;
      end;

      Info('MTU after the second probing: '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.MTU)));
      Info('oversized datagrams rejected: '+TRNLRawByteString(IntToStr(FaultInjector.CountOversizedDatagrams)));

      CheckAtMostInt64(HostPair.ClientPeer.MTU,MTUAfterGrowing,
                       'the second probing must not have grown the MTU');

      // The decisive part: the queue must still be flowing. The keep alive of this connection
      // travels through the very same outgoing queue as the stuck block packets, so surviving
      // well past the connection timeout proves that nothing is blocking it.
      if not Check(HostPair.Pump(TRNLInt64(HostPair.Client.ConnectionTimeout)+
                                 (TRNLInt64(HostPair.Client.ConnectionTimeout) div 2)),
                   'the host service loop must stay alive') then begin
       exit;
      end;

      CheckEqualsInt64(HostPair.CountClientDisconnectEvents,0,
                       'the client must not drop the connection because of a block packet which no longer fits');

      CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                       'the server must not drop the connection because of a block packet which no longer fits');

      // And once the path carries the built fragments again, the message has to arrive
      FaultInjector.MaximumDatagramSize:=0;

      if not Check(HostPair.PumpUntilServerReceived(1,30000,ElapsedMilliseconds),
                   'the host service loop must stay alive while recovering') then begin
       exit;
      end;

      Info('recovery took '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      if CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                          'the pending message must arrive once its datagrams fit again') then begin
       CheckEqualsInt64(length(HostPair.ServerReceivedMessages[0]),TRNLInt64(length(LargeMessage)),
                        'and it must arrive complete');
      end;

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;


// ---------------------------------------------------------------------------------------
// Container behavior
// ---------------------------------------------------------------------------------------

// The queues of RNL back up in exactly the situations which matter most: a peer which stops
// acknowledging, a burst which the socket does not accept right now, an application which does
// not drain its events fast enough. Growing such a queue by a single element per enqueue makes
// growing it to n elements cost O(n^2) element copies, all of it while holding the queue lock,
// which turns into a multi second freeze of the service thread and is indistinguishable from a
// deadlock when looked at in a debugger.
//
// This goes straight at the container rather than through a host, because the quadratic term
// only becomes unmistakable at element counts which no host level test would ever produce.
procedure TestQueueGrowthIsNotQuadratic;
const COUNT_ITEMS=200000;
      TIME_BUDGET_MILLISECONDS=2000;
var Instance:TRNLInstance;
    Queue:TRNLQueue<TRNLSizeInt>;
    Index,Value:TRNLSizeInt;
    StartTime:TRNLTime;
    ElapsedMilliseconds:TRNLInt64;
    Ordered:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('queue growth is not quadratic');
 Watchdog:=TRNLTestWatchdog.Create('queue growth',120000);
 try

  Instance:=TRNLInstance.Create;
  try

   Queue:=TRNLQueue<TRNLSizeInt>.Create;
   try

    StartTime:=Instance.Time;

    for Index:=1 to COUNT_ITEMS do begin
     Queue.Enqueue(Index);
    end;

    ElapsedMilliseconds:=TRNLTime.RelativeDifference(Instance.Time,StartTime);

    Info('enqueueing '+TRNLRawByteString(IntToStr(COUNT_ITEMS))+' items took '+
         TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

    CheckEqualsInt64(Queue.Count,COUNT_ITEMS,'every item must be in the queue');

    CheckAtMostInt64(ElapsedMilliseconds,TIME_BUDGET_MILLISECONDS,
                     'enqueueing must not degrade into a quadratic number of element copies');

    // And the queue has to still be a queue afterwards, in order and complete
    Ordered:=true;
    for Index:=1 to COUNT_ITEMS do begin
     if not Queue.Dequeue(Value) then begin
      Ordered:=false;
      break;
     end;
     if Value<>Index then begin
      Ordered:=false;
      break;
     end;
    end;

    Check(Ordered,'the geometric growth must not disturb the order or completeness of the queue');

    CheckEqualsInt64(Queue.Count,0,'the queue must be empty again afterwards');

   finally
    FreeAndNil(Queue);
   end;

  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Address changes
// ---------------------------------------------------------------------------------------

// The source address of a peer does change in practice, through a NAT rebinding after an idle
// period, through a carrier grade NAT reassigning its ports, or through a handover between
// networks. A host has to follow such a change, and it may only do so for a datagram which
// authenticated correctly and passed the replay window, so that an address can not be moved by
// anyone who merely knows a peer ID.
//
// Not following it does not produce a clean failure either. Since the peer lookup goes by peer
// ID, the receiving side keeps receiving and therefore keeps considering the connection alive,
// while everything it sends goes to an address which no longer exists. The result is a half open
// connection which the connection timeout can not clean up, because incoming traffic keeps
// refreshing it.
procedure TestPeerFollowsAnAuthenticatedAddressChange;
const SERVER_PORT=18244;
      CLIENT_PORT=18245;
      CLIENT_PORT_AFTER_REBINDING=18246;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    OldClientAddress,NewClientAddress:TRNLAddress;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a peer follows an authenticated address change');
 Watchdog:=TRNLTestWatchdog.Create('address change',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector,SERVER_PORT,CLIENT_PORT);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
       exit;
      end;

      // Both directions have to work before anything is changed, so that a later failure can
      // not be blamed on the setup
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(1));
      HostPair.ServerPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(2));

      if not Check(HostPair.PumpUntilServerReceived(1,10000,ElapsedMilliseconds) and
                   HostPair.PumpUntilClientReceived(1,10000,ElapsedMilliseconds),
                   'the host service loop must stay alive') then begin
       exit;
      end;

      if not (CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,'the setup must deliver towards the server') and
              CheckEqualsInt64(HostPair.ClientReceivedMessages.Count,1,'the setup must deliver towards the client')) then begin
       exit;
      end;

      Info('server sees the client at port '+TRNLRawByteString(IntToStr(HostPair.ServerPeer.Address^.Port)));

      FaultInjector.AddressSetHost(OldClientAddress,'127.0.0.1');
      OldClientAddress.Port:=CLIENT_PORT;

      FaultInjector.AddressSetHost(NewClientAddress,'127.0.0.1');
      NewClientAddress.Port:=CLIENT_PORT_AFTER_REBINDING;

      // And now the address of the client changes underneath the running connection
      FaultInjector.RebindSourceAddress(OldClientAddress,NewClientAddress);

      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(3));
      HostPair.ServerPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(4));

      if not Check(HostPair.PumpUntilServerReceived(2,20000,ElapsedMilliseconds),
                   'the host service loop must stay alive') then begin
       exit;
      end;

      if not Check(HostPair.PumpUntilClientReceived(2,20000,ElapsedMilliseconds),
                   'the host service loop must stay alive') then begin
       exit;
      end;

      Info('server sees the client at port '+TRNLRawByteString(IntToStr(HostPair.ServerPeer.Address^.Port))+' now');
      Info('rebound source addresses: '+TRNLRawByteString(IntToStr(FaultInjector.CountRebindenSourceAddresses)));
      Info('datagrams towards the stale address: '+TRNLRawByteString(IntToStr(FaultInjector.CountDatagramsToStaleAddress)));
      Info('server counted peer address changes: '+TRNLRawByteString(IntToStr(HostPair.Server.TotalPeerAddressChanges)));

      CheckAtLeastInt64(FaultInjector.CountRebindenSourceAddresses,1,
                        'the test must actually have changed the source address of the client');

      CheckAtLeastInt64(HostPair.Server.TotalPeerAddressChanges,1,
                        'the server must have followed the address change');

      CheckEqualsInt64(HostPair.ServerPeer.Address^.Port,CLIENT_PORT_AFTER_REBINDING,
                       'the server must have adopted the new address of its peer');

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,2,
                       'traffic towards the server must continue across the address change');

      CheckEqualsInt64(HostPair.ClientReceivedMessages.Count,2,
                       'traffic towards the client must continue across the address change, '+
                       'which it only can if the server followed the address');

      CheckEqualsInt64(HostPair.CountClientDisconnectEvents,0,
                       'the client must not drop the connection over an address change');

      CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                       'the server must not drop the connection over an address change');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Disconnecting
// ---------------------------------------------------------------------------------------

// A delayed disconnect waits for everything still outgoing to be delivered. That wait needs an
// upper bound of its own, because otherwise one single item which can not be delivered any more
// keeps the peer in that state, and the disconnect then only ever happens through the connection
// timeout, which is a completely different and much longer period.
procedure TestDelayedDisconnectAlwaysTerminates;
const SMALL_DATAGRAM_LIMIT=400;
      MESSAGE_PADDING_SIZE=600;
      PENDING_DISCONNECTION_TIMEOUT=1000;
      CONNECTION_TIMEOUT=30000;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    StartTime:TRNLTime;
    ElapsedMilliseconds,TimeBudgetMilliseconds:TRNLInt64;
    HostServiceLoopAlive:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a delayed disconnect always terminates');
 Watchdog:=TRNLTestWatchdog.Create('delayed disconnect',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      // A short disconnection timeout against a long connection timeout, so that it is
      // unambiguous which of the two ended the wait
      HostPair.Client.PendingDisconnectionTimeout:=PENDING_DISCONNECTION_TIMEOUT;
      HostPair.Client.ConnectionTimeout:=CONNECTION_TIMEOUT;
      HostPair.Server.ConnectionTimeout:=CONNECTION_TIMEOUT;

      if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
       exit;
      end;

      // Undeliverable from here on
      FaultInjector.MaximumDatagramSize:=SMALL_DATAGRAM_LIMIT;

      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(1,MESSAGE_PADDING_SIZE));

      if not Check(HostPair.Pump(300),'the host service loop must stay alive') then begin
       exit;
      end;

      HostPair.ClientPeer.Disconnect(0,true);

      // Generous enough for the disconnection handshake itself, and still far below the
      // connection timeout
      TimeBudgetMilliseconds:=(PENDING_DISCONNECTION_TIMEOUT*4)+2000;

      Info('pending disconnection timeout: '+TRNLRawByteString(IntToStr(PENDING_DISCONNECTION_TIMEOUT))+' ms');
      Info('connection timeout: '+TRNLRawByteString(IntToStr(CONNECTION_TIMEOUT))+' ms');
      Info('time budget: '+TRNLRawByteString(IntToStr(TimeBudgetMilliseconds))+' ms');

      StartTime:=Instance.Time;

      // The assertion deliberately sits outside of this loop, so that the number of checks of
      // this test does not depend on how many iterations the loop happened to need
      HostServiceLoopAlive:=true;

      repeat
       if not HostPair.Pump(100) then begin
        HostServiceLoopAlive:=false;
        break;
       end;
       ElapsedMilliseconds:=TRNLTime.RelativeDifference(Instance.Time,StartTime);
      until (HostPair.CountClientDisconnectEvents>0) or
            (ElapsedMilliseconds>=CONNECTION_TIMEOUT);

      Info('the delayed disconnect completed after '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      if not Check(HostServiceLoopAlive,'the host service loop must stay alive') then begin
       exit;
      end;

      if not CheckAtLeastInt64(HostPair.CountClientDisconnectEvents,1,
                               'the delayed disconnect must complete at all') then begin
       exit;
      end;

      CheckAtMostInt64(ElapsedMilliseconds,TimeBudgetMilliseconds,
                       'the delayed disconnect must be bounded by the disconnection timeout '+
                       'and not by the connection timeout');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// A reliable block packet whose acknowledgement is lost for good used to be retransmitted until
// the end of time. The connection timeout does cover the ordinary case, but not the one where
// other traffic keeps arriving and therefore keeps the connection looking alive while one
// channel is permanently stuck, so the retransmission itself needs a bound.
procedure TestUndeliverableReliablePacketGivesUpOnThePeer;
const SMALL_DATAGRAM_LIMIT=400;
      MESSAGE_PADDING_SIZE=600;
      MAXIMUM_SEND_ATTEMPTS=4;
      CONNECTION_TIMEOUT=60000;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    StartTime:TRNLTime;
    ElapsedMilliseconds:TRNLInt64;
    HostServiceLoopAlive:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('an undeliverable reliable packet leads to giving up on the peer');
 Watchdog:=TRNLTestWatchdog.Create('give up on peer',180000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      // A connection timeout far beyond the test, so that giving up is unambiguously what ended
      // this connection, and a low attempt limit, so that it happens quickly
      HostPair.Client.ConnectionTimeout:=CONNECTION_TIMEOUT;
      HostPair.Server.ConnectionTimeout:=CONNECTION_TIMEOUT;
      HostPair.Client.MaximumReliableBlockPacketSendAttempts:=MAXIMUM_SEND_ATTEMPTS;

      if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
       exit;
      end;

      Info('maximum send attempts: '+TRNLRawByteString(IntToStr(MAXIMUM_SEND_ATTEMPTS)));
      Info('connection timeout: '+TRNLRawByteString(IntToStr(CONNECTION_TIMEOUT))+' ms');

      // The payload can not get through from here on, while the keep alive still can, so the
      // connection keeps looking perfectly alive
      FaultInjector.MaximumDatagramSize:=SMALL_DATAGRAM_LIMIT;

      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(1,MESSAGE_PADDING_SIZE));

      StartTime:=Instance.Time;

      // The assertion deliberately sits outside of this loop, so that the number of checks of
      // this test does not depend on how many iterations the loop happened to need
      HostServiceLoopAlive:=true;

      repeat
       if not HostPair.Pump(100) then begin
        HostServiceLoopAlive:=false;
        break;
       end;
       ElapsedMilliseconds:=TRNLTime.RelativeDifference(Instance.Time,StartTime);
      until (HostPair.Client.TotalPeersGivenUpOn>0) or
            (ElapsedMilliseconds>=40000);

      Info('gave up after '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      if not Check(HostServiceLoopAlive,'the host service loop must stay alive') then begin
       exit;
      end;
      Info('peers given up on: '+TRNLRawByteString(IntToStr(HostPair.Client.TotalPeersGivenUpOn)));

      CheckAtLeastInt64(HostPair.Client.TotalPeersGivenUpOn,1,
                        'an endlessly undeliverable reliable block packet must lead to giving up');

      CheckAtMostInt64(ElapsedMilliseconds,TRNLInt64(CONNECTION_TIMEOUT) div 2,
                       'giving up must happen well before the connection timeout would, '+
                       'because the connection timeout is exactly what does not fire here');

      // And it has to actually result in a disconnect, not just in a counter
      if not Check(HostPair.Pump(5000),'the host service loop must stay alive') then begin
       exit;
      end;

      CheckAtLeastInt64(HostPair.CountClientDisconnectEvents,1,
                        'giving up on a peer must surface as a disconnect event');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Exactly once delivery
// ---------------------------------------------------------------------------------------

// A reliable channel promises every message exactly once. On an unordered one the payload is
// handed to the application as soon as it arrives, rather than in sequence, so a retransmission
// which arrives while the original is still inside the receive window has to be recognised as
// the duplicate it is. The replay window one layer below does not help here, because a
// retransmission carries a fresh encrypted packet sequence number and is therefore no replay.
//
// Reaching that state needs three things at once, which is why plain random packet loss is a
// poor way to ask for it: the loss has to hit the right things, and if it hits the payload
// instead of only the acknowledgement, then the retransmission is not a duplicate at all.
//
//   1. an earlier block packet has to be missing, so that the receive window can not advance and
//      therefore keeps the later one in its slot
//   2. a later block packet has to arrive and be delivered
//   3. the acknowledgement of that later one has to get lost, so that it is retransmitted
//
// All three are arranged deterministically here. The first message is made permanently
// undeliverable through its size, which parks the window base in front of it for good, and the
// acknowledgements towards the client are then dropped for a while, which is what forces the
// retransmission of the second message.
procedure TestReliableUnorderedChannelDeliversEachMessageOnce;
const SERVER_PORT=18254;
      CLIENT_PORT=18255;
      // Everything above this never leaves, everything below it passes
      DATAGRAM_LIMIT=400;
      // Large enough for two separate purposes at once. Its datagram has to end up above the
      // limit, so that its block packet can never be delivered and the window base stays parked
      // in front of it. And it has to leave so little room in a datagram of the default MTU that
      // the second message can not be appended alongside it, because otherwise both block
      // packets travel in one single datagram, that one datagram is over the limit as a whole,
      // and then neither of the two arrives.
      BLOCKING_MESSAGE_PADDING_SIZE=780;
      // Small enough to fit into a datagram below the limit all by itself
      DELIVERED_MESSAGE_PADDING_SIZE=64;
      // Effectively everything towards the client for the duration of the interesting window.
      // It has to be set up before the payload is even sent, because an acknowledgement is small
      // enough to slip below the datagram limit, and once the client has seen it, it has no
      // reason left to retransmit anything.
      COUNT_ACKNOWLEDGEMENT_DATAGRAMS_TO_DROP=1000;
      // Long enough for several retransmission timeouts of the second message, and short enough
      // to stay well below the connection timeout, since the client hears nothing at all here
      BLACKOUT_MILLISECONDS=2500;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    ClientAddress:TRNLAddress;
    BlockingMessage,DeliveredMessage:TRNLRawByteString;
    ElapsedMilliseconds:TRNLInt64;
    Index,CountDeliveries:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a reliable unordered channel delivers each message exactly once');
 Watchdog:=TRNLTestWatchdog.Create('exactly once delivery',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector,SERVER_PORT,CLIENT_PORT);
     try

      if not Check(HostPair.Connect(5000),'the handshake must succeed without any injected faults') then begin
       exit;
      end;

      FaultInjector.AddressSetHost(ClientAddress,'127.0.0.1');
      ClientAddress.Port:=CLIENT_PORT;

      BlockingMessage:=TestMessageText(1,BLOCKING_MESSAGE_PADDING_SIZE);
      DeliveredMessage:=TestMessageText(2,DELIVERED_MESSAGE_PADDING_SIZE);

      Info('peer MTU: '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.MTU))+
           ', blocking message: '+TRNLRawByteString(IntToStr(length(BlockingMessage)))+
           ' bytes, delivered message: '+TRNLRawByteString(IntToStr(length(DeliveredMessage)))+
           ' bytes, datagram limit: '+TRNLRawByteString(IntToStr(DATAGRAM_LIMIT))+' bytes');

      FaultInjector.MaximumDatagramSize:=DATAGRAM_LIMIT;

      // Both of these have to be in place before anything is sent
      FaultInjector.DropNextOutgoingDatagramsToAddress(ClientAddress,COUNT_ACKNOWLEDGEMENT_DATAGRAMS_TO_DROP);

      // The blocking one first, so that it takes the lower block packet sequence number
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_UNORDERED].SendMessageRawByteString(BlockingMessage);
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_UNORDERED].SendMessageRawByteString(DeliveredMessage);

      if not Check(HostPair.PumpUntilServerReceived(1,10000,ElapsedMilliseconds),
                   'the host service loop must stay alive') then begin
       exit;
      end;

      Info('oversized datagrams rejected: '+TRNLRawByteString(IntToStr(FaultInjector.CountOversizedDatagrams)));
      Info('messages delivered so far: '+TRNLRawByteString(IntToStr(HostPair.ServerReceivedMessages.Count)));

      CheckAtLeastInt64(FaultInjector.CountOversizedDatagrams,1,
                        'the blocking message must actually have been kept from being delivered');

      if not CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                              'the second message must have been delivered while the first one is still missing') then begin
       exit;
      end;

      // The client hears nothing at all during this window, so it retransmits the block packet
      // which the server has already delivered
      if not Check(HostPair.Pump(BLACKOUT_MILLISECONDS),'the host service loop must stay alive') then begin
       exit;
      end;

      Info('datagrams dropped towards the client: '+TRNLRawByteString(IntToStr(FaultInjector.CountDeterministicallyDroppedDatagrams)));
      Info('messages delivered in total: '+TRNLRawByteString(IntToStr(HostPair.ServerReceivedMessages.Count)));

      CheckAtLeastInt64(FaultInjector.CountDeterministicallyDroppedDatagrams,1,
                        'the test must actually have dropped the acknowledgements it intended to drop');

      CountDeliveries:=0;
      for Index:=0 to HostPair.ServerReceivedMessages.Count-1 do begin
       if TRNLRawByteString(HostPair.ServerReceivedMessages[Index])=DeliveredMessage then begin
        inc(CountDeliveries);
       end;
      end;

      Info('deliveries of the retransmitted message: '+TRNLRawByteString(IntToStr(CountDeliveries)));

      CheckEqualsInt64(CountDeliveries,1,
                       'a retransmission of a block packet which is still inside the receive window '+
                       'must not hand the very same message to the application a second time');

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,1,
                       'and nothing else may have been delivered either, since the first message '+
                       'still can not get through');

      // Once the datagrams fit again and the client can hear again, the blocked message has to
      // arrive as well, exactly once
      FaultInjector.MaximumDatagramSize:=0;
      FaultInjector.DropNextOutgoingDatagramsToAddress(ClientAddress,0);

      if not Check(HostPair.PumpUntilServerReceived(2,20000,ElapsedMilliseconds),
                   'the host service loop must stay alive while recovering') then begin
       exit;
      end;

      if not Check(HostPair.Pump(1500),'the host service loop must stay alive') then begin
       exit;
      end;

      Info('messages delivered after the recovery: '+TRNLRawByteString(IntToStr(HostPair.ServerReceivedMessages.Count)));

      CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,2,
                       'both messages must have arrived exactly once each after the recovery');

      CountDeliveries:=0;
      for Index:=0 to HostPair.ServerReceivedMessages.Count-1 do begin
       if TRNLRawByteString(HostPair.ServerReceivedMessages[Index])=BlockingMessage then begin
        inc(CountDeliveries);
       end;
      end;

      CheckEqualsInt64(CountDeliveries,1,
                       'the formerly blocked message must have arrived exactly once as well');

      CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                       'none of this may drop the connection');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestCompressedTransferStaysIntact;
const COUNT_MESSAGES=20;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    ElapsedMilliseconds:TRNLInt64;
    Expected:TRNLRawByteString;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a compressed transfer stays intact');
 Watchdog:=TRNLTestWatchdog.Create('compressed transfer',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    HostPair:=TRNLTestHostPair.Create(Instance,VirtualNetwork);
    try

     HostPair.Client.Compressor:=TRNLCompressorLZBRRC.Create;
     HostPair.Server.Compressor:=TRNLCompressorLZBRRC.Create;

     if not Check(HostPair.Connect(5000),'the handshake must succeed with a compressor in place') then begin
      exit;
     end;

     for Index:=1 to COUNT_MESSAGES do begin
      // Highly repetitive, so that the compressor really does kick in and the compressed
      // receive path is the one being taken
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,700));
     end;

     if not Check(HostPair.PumpUntilServerReceived(COUNT_MESSAGES,30000,ElapsedMilliseconds),
                  'the host service loop must stay alive with a compressor in place') then begin
      exit;
     end;

     Info('transferred '+TRNLRawByteString(IntToStr(COUNT_MESSAGES))+
          ' compressible messages in '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

     if not CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,COUNT_MESSAGES,
                             'every message must arrive through the compressed path') then begin
      exit;
     end;

     for Index:=1 to COUNT_MESSAGES do begin
      Expected:=TestMessageText(Index,700);
      CheckEqualsRawByteString(TRNLRawByteString(HostPair.ServerReceivedMessages[Index-1]),Expected,
                               'compressed message '+TRNLRawByteString(IntToStr(Index))+' must arrive intact and in order');
     end;

     CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                      'compression must not drop the connection');

    finally
     FreeAndNil(HostPair);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;


// ---------------------------------------------------------------------------------------
// Kernel object usage
// ---------------------------------------------------------------------------------------

// On Windows the socket wait is emulated on top of WSAEventSelect and
// WSAWaitForMultipleEvents, and that emulation used to create one event object per socket per
// call and destroy it again at the end of the same call. A host running a thousand service
// iterations per second, which is nothing unusual for a game server, therefore created and
// destroyed a couple of thousand kernel objects per second.
//
// Besides being wasteful, that is a failure path: under handle pressure WSACreateEvent returns
// WSA_INVALID_EVENT, the emulation reports an error, and the host service loop terminates over
// it. So the handle count has to stay flat no matter how often the host is serviced.
//
// Everywhere except Windows this test has nothing to measure, since those platforms call poll
// or select directly and allocate nothing per call.
procedure TestSocketWaitDoesNotChurnKernelObjects;
const COUNT_ITERATIONS=1000;
      // Must not be zero. With a timeout of zero DispatchIteration returns before it ever gets to
      // the socket wait, and then this test measures nothing at all.
      SERVICE_TIMEOUT_MILLISECONDS=1;
      // One host, one address family, so one socket, and therefore one event object. The bound is
      // a little above that, so that this asserts "proportional to the sockets" rather than an
      // exact number.
      TOLERATED_EVENTS=4;
var Instance:TRNLInstance;
    Network:TRNLRealNetwork;
    Host:TRNLHost;
    Event:TRNLHostEvent;
    Index:TRNLSizeInt;
    EventsAfterWarmup,EventsAtEnd:TRNLUInt64;
{$if defined(Windows)}
    HandlesBefore,HandlesAfter:TRNLUInt32;
{$ifend}
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the socket wait does not churn kernel objects');
 Watchdog:=TRNLTestWatchdog.Create('kernel object churn',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLRealNetwork.Create(Instance);
   try
    Host:=TRNLHost.Create(Instance,Network);
    try

     Host.Address.Host:=RNL_HOST_ANY;
     Host.Address.Port:=0;
     Host.Interruptible:=true;
     Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

{$if defined(Windows)}
     HandlesBefore:=0;
     HandlesAfter:=0;
{$ifend}

     Event.Initialize;
     try

      // A few rounds up front, so that whatever is allocated once and then kept is already in
      // place when the baseline is taken
      for Index:=1 to 32 do begin
       Host.Service(Event,SERVICE_TIMEOUT_MILLISECONDS);
       Event.Free;
      end;

      EventsAfterWarmup:=Network.TotalCreatedSocketWaitEvents;

{$if defined(Windows)}
      GetProcessHandleCount(GetCurrentProcess,HandlesBefore);
{$ifend}

      for Index:=1 to COUNT_ITERATIONS do begin
       Host.Service(Event,SERVICE_TIMEOUT_MILLISECONDS);
       Event.Free;
      end;

      EventsAtEnd:=Network.TotalCreatedSocketWaitEvents;

{$if defined(Windows)}
      GetProcessHandleCount(GetCurrentProcess,HandlesAfter);
{$ifend}

     finally
      Event.Free;
     end;

     Info('socket wait event objects created: '+TRNLRawByteString(IntToStr(EventsAtEnd))+
          ' in total, '+TRNLRawByteString(IntToStr(EventsAtEnd-EventsAfterWarmup))+
          ' of them during '+TRNLRawByteString(IntToStr(COUNT_ITERATIONS))+' service iterations');

     // Both branches assert the correct expectation of their platform, and both count as one
     // check, so that the total number of checks stays the same everywhere. On Windows this also
     // guards against the test quietly measuring nothing, which is what happens with a service
     // timeout of zero, since the socket wait is then never reached at all.
{$if defined(Windows)}
     CheckAtLeastInt64(TRNLInt64(EventsAtEnd),1,
                       'the socket wait must actually have been reached, otherwise this test '+
                       'measures nothing');
{$else}
     CheckEqualsInt64(TRNLInt64(EventsAtEnd),0,
                      'no event objects may be created where the socket wait uses poll or '+
                      'select directly');
{$ifend}

{$if defined(Windows)}
     // Only an extra observation, because wine reports zero here, which makes it useless as the
     // actual measure
     Info('process handle count: '+TRNLRawByteString(IntToStr(HandlesBefore))+
          ' before, '+TRNLRawByteString(IntToStr(HandlesAfter))+' after');
{$ifend}

     // The decisive one. Before the event objects were cached per socket, this grew by one per
     // socket per service iteration, so by two thousand over this loop.
     CheckEqualsInt64(TRNLInt64(EventsAtEnd-EventsAfterWarmup),0,
                      'servicing a host must not create further kernel objects per call');

     CheckAtMostInt64(TRNLInt64(EventsAtEnd),TOLERATED_EVENTS,
                      'the number of event objects must stay proportional to the number of '+
                      'sockets and not to the number of calls');

     // And the host has to still work afterwards, so that the caching did not simply break the
     // socket wait
     CheckEqualsInt64(TRNLInt64(Host.TotalHardReceiveFailures+Host.TotalHardSendFailures),0,
                      'the cached event objects must not break the socket wait');

    finally
     FreeAndNil(Host);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Unreliable channels
// ---------------------------------------------------------------------------------------

// Both unreliable channels share one fragmentation implementation and differ only in the size and
// the content of their two packet headers, so both of them have to be exercised, and both of them
// with a payload small enough for a single block packet and with one large enough to be split
// across several. A wrong header size would corrupt the payload offset within the block packet, a
// wrong header content would break the reassembly, and neither would show up on the short path
// alone.
//
// No loss is injected here. These channels do not retransmit, so the point of this test is that
// what does arrive arrives intact, complete and, on the ordered channel, in order.
procedure TestUnreliableChannelsTransportShortAndLongMessages;
const COUNT_MESSAGES=8;
      SHORT_PAYLOAD_SIZE=64;
      // Several times the default MTU, so that this really is split into several block packets
      LONG_PAYLOAD_SIZE=3000;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    Index,Channel,CountFound:TRNLSizeInt;
    Expected:TRNLRawByteString;
    ElapsedMilliseconds:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the unreliable channels transport short and long messages');
 Watchdog:=TRNLTestWatchdog.Create('unreliable channels',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    HostPair:=TRNLTestHostPair.Create(Instance,VirtualNetwork);
    try

     if not Check(HostPair.Connect(5000),'the handshake must succeed') then begin
      exit;
     end;

     for Channel:=RNL_TEST_HOST_PAIR_CHANNEL_UNRELIABLE_ORDERED to RNL_TEST_HOST_PAIR_CHANNEL_UNRELIABLE_UNORDERED do begin

      HostPair.ServerReceivedMessages.Clear;

      // Alternating short and long, so that both block packet shapes of this channel are used and
      // a wrong header size shows up as a corrupted or missing payload
      for Index:=1 to COUNT_MESSAGES do begin
       if (Index and 1)<>0 then begin
        HostPair.ClientPeer.Channels[Channel].SendMessageRawByteString(TestMessageText(Index,SHORT_PAYLOAD_SIZE));
       end else begin
        HostPair.ClientPeer.Channels[Channel].SendMessageRawByteString(TestMessageText(Index,LONG_PAYLOAD_SIZE));
       end;
      end;

      if not Check(HostPair.PumpUntilServerReceived(COUNT_MESSAGES,20000,ElapsedMilliseconds),
                   'the host service loop must stay alive') then begin
       exit;
      end;

      Info('channel '+TRNLRawByteString(IntToStr(Channel))+': '+
           TRNLRawByteString(IntToStr(HostPair.ServerReceivedMessages.Count))+' of '+
           TRNLRawByteString(IntToStr(COUNT_MESSAGES))+' message(s) in '+
           TRNLRawByteString(IntToStr(ElapsedMilliseconds))+' ms');

      // Nothing is lost on a virtual network without any injected interference, so everything
      // which was sent has to be here
      if not CheckEqualsInt64(HostPair.ServerReceivedMessages.Count,COUNT_MESSAGES,
                              'every message must arrive on channel '+TRNLRawByteString(IntToStr(Channel))) then begin
       exit;
      end;

      CountFound:=0;
      for Index:=1 to COUNT_MESSAGES do begin
       if (Index and 1)<>0 then begin
        Expected:=TestMessageText(Index,SHORT_PAYLOAD_SIZE);
       end else begin
        Expected:=TestMessageText(Index,LONG_PAYLOAD_SIZE);
       end;
       if HostPair.ServerReceivedMessages.IndexOf(String(Expected))>=0 then begin
        inc(CountFound);
       end;
      end;

      CheckEqualsInt64(CountFound,COUNT_MESSAGES,
                       'every message must arrive intact and complete on channel '+
                       TRNLRawByteString(IntToStr(Channel)));

      // The ordered channel additionally has to preserve the order it was given
      if Channel=RNL_TEST_HOST_PAIR_CHANNEL_UNRELIABLE_ORDERED then begin
       CountFound:=0;
       for Index:=1 to COUNT_MESSAGES do begin
        if (Index and 1)<>0 then begin
         Expected:=TestMessageText(Index,SHORT_PAYLOAD_SIZE);
        end else begin
         Expected:=TestMessageText(Index,LONG_PAYLOAD_SIZE);
        end;
        if TRNLRawByteString(HostPair.ServerReceivedMessages[Index-1])=Expected then begin
         inc(CountFound);
        end;
       end;
       CheckEqualsInt64(CountFound,COUNT_MESSAGES,
                        'the unreliable ordered channel must preserve the order of its messages');
      end;

     end;

     CheckEqualsInt64(HostPair.CountServerDisconnectEvents,0,
                      'none of this may drop the connection');

    finally
     FreeAndNil(HostPair);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// A handshake in progress and the flooding limit
// ---------------------------------------------------------------------------------------

// The per address flooding limit exists to keep an unknown address from opening connection
// attempts faster than the host can carry them. It used to count every arriving connection
// request, including the repetitions of a handshake which is already under way, and those are
// not attempts at all: an initiator repeats its request every fPendingConnectionSendTimeout
// until it hears back, and one which fans out over several candidates sends one per candidate
// per repetition. So the very thing the limit is meant to protect, a connection that is trying
// to come up, was what ran into it first.
//
// What separates the two cases is the salt: every repetition of one handshake carries the same
// one and therefore means the same connection candidate, while a flood has to invent a new salt
// per request to look like a new attempt, and each of those still meets the limit.
//
// The construction below is the smallest one in which the difference is visible. The answers of
// the server are dropped for a while, which is exactly what makes the client repeat, and the
// budget is set to a single request with a period far longer than the test, so that a limit
// which counts repetitions has nothing left to give for the rest of the run.
procedure TestRepeatedHandshakeRequestsDoNotEatTheFloodingBudget;
const COUNT_DROPPED_ANSWERS=4;
      CLIENT_PORT=18235;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    ClientAddress:TRNLAddress;
    Connected:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the repetitions of one handshake do not eat the flooding budget');
 Watchdog:=TRNLTestWatchdog.Create('handshake repetitions and flooding limit',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      // One single request per address, and a period which outlasts the whole test, so that a
      // budget once spent stays spent. Without that the period would simply refill and the
      // connection would come up a second later, which would prove nothing.
      HostPair.Server.RateLimiterHostAddressBurst:=1;
      HostPair.Server.RateLimiterHostAddressPeriod:=60000;

      FillChar(ClientAddress,SizeOf(TRNLAddress),#0);
      FaultInjector.AddressSetHost(ClientAddress,'127.0.0.1');
      ClientAddress.Port:=CLIENT_PORT;

      // The answers of the server, and only those, get lost for a while. The client keeps its
      // request going meanwhile, which is what puts several of them in front of the limit.
      FaultInjector.DropNextOutgoingDatagramsToAddress(ClientAddress,COUNT_DROPPED_ANSWERS);

      Connected:=HostPair.Connect(5000);

      Info('dropped answers: '+TRNLRawByteString(IntToStr(FaultInjector.CountDeterministicallyDroppedDatagrams))+
           ', flooding budget: '+TRNLRawByteString(IntToStr(HostPair.Server.RateLimiterHostAddressBurst))+
           ' request(s) per '+TRNLRawByteString(IntToStr(HostPair.Server.RateLimiterHostAddressPeriod))+' ms');
      Info('rate limited connection requests: '+
           TRNLRawByteString(IntToStr(HostPair.Server.TotalRateLimitedConnectionRequests)));

      // A precondition rather than a result: at least the first answer has to have gone missing,
      // because that is what makes the client repeat at all. It stays deliberately at one, since
      // the later drops only happen if the server is still answering, which is exactly the thing
      // under test here.
      CheckAtLeastInt64(FaultInjector.CountDeterministicallyDroppedDatagrams,1,
                        'the client has to have been left without an answer at least once');

      Check(Connected,'a handshake which only has to repeat itself must still come up');

      CheckEqualsInt64(HostPair.Server.TotalRateLimitedConnectionRequests,0,
                       'and none of its repetitions may be turned away as flooding');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// What kind of NAT is in the way
// ---------------------------------------------------------------------------------------

// A server reflexive candidate is only worth something if the address a STUN server saw is also
// the address a peer will see. That holds for a NAT which keeps one mapping per socket and fails
// for one which picks a new one per destination, and the difference is not visible from a single
// binding request: one answer is just an address, and every NAT produces one.
//
// Two servers on different hosts make it visible. Same answer twice means the mapping does not
// depend on who is being written to; two different answers mean it does. A third server, on the
// host already asked but on another port, then says whether the port is part of it too.
//
// All four simulated NAT kinds are put through it, which is what makes the result meaningful: the
// three restricting ones differ in their filtering and share their mapping, so a detection which
// confused the two halves would have to get at least one of them wrong.
procedure TestNATMappingBehaviorIsDetectedForEveryNATKind;
const INSIDE_HOST='127.0.0.1';
      INSIDE_PORT=18530;
      EXTERNAL_HOST='198.51.100.9';
      STUN_HOST_A='203.0.113.1';
      STUN_HOST_B='203.0.113.2';
      STUN_PORT_A=3478;
      STUN_PORT_B=3479;
var Watchdog:TRNLTestWatchdog;
    Behavior:TRNLNATMappingBehavior;

 function NameOf(const aBehavior:TRNLNATMappingBehavior):TRNLRawByteString;
 begin
  case aBehavior of
   RNL_NAT_MAPPING_BEHAVIOUR_NONE:begin
    result:='none';
   end;
   RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT:begin
    result:='endpoint independent';
   end;
   RNL_NAT_MAPPING_BEHAVIOUR_DESTINATION_DEPENDENT:begin
    result:='destination dependent';
   end;
   RNL_NAT_MAPPING_BEHAVIOUR_ADDRESS_DEPENDENT:begin
    result:='address dependent';
   end;
   RNL_NAT_MAPPING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT:begin
    result:='address and port dependent';
   end;
   else begin
    result:='unknown';
   end;
  end;
 end;

 // aBehindNAT false runs the very same thing on the bare virtual network, which is the reference
 // point: whatever the detection reports there is what no NAT looks like.
 function Detect(const aBehindNAT:boolean;
                 const aKind:TRNLTestNATKind;
                 out aResult:TRNLNATDetectionResult):boolean;
 var Instance:TRNLInstance;
     VirtualNetwork:TRNLVirtualNetwork;
     NAT:TRNLTestNATNetwork;
     Network:TRNLNetwork;
     BehaviorServer:TRNLTestSTUNBehaviorServer;
     Host:TRNLHost;
     Inside:TRNLAddress;
     Servers:array[0..2] of TRNLAddress;
     ExternalHost:TRNLHostAddress;

  function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
  begin
   FillChar(result,SizeOf(TRNLAddress),#0);
   VirtualNetwork.AddressSetHost(result,aHost);
   result.Port:=aPort;
  end;

 begin

  result:=false;
  FillChar(aResult,SizeOf(TRNLNATDetectionResult),#0);

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    Inside:=AddressOf(INSIDE_HOST,INSIDE_PORT);
    ExternalHost:=AddressOf(EXTERNAL_HOST,0).Host;
    Servers[0]:=AddressOf(STUN_HOST_A,STUN_PORT_A);
    Servers[1]:=AddressOf(STUN_HOST_B,STUN_PORT_A);
    Servers[2]:=AddressOf(STUN_HOST_A,STUN_PORT_B);

    NAT:=nil;
    try

     if aBehindNAT then begin
      NAT:=TRNLTestNATNetwork.Create(Instance,VirtualNetwork,aKind,ExternalHost,Inside.Host);
      NAT.AddInside(Inside);
      Network:=NAT;
     end else begin
      Network:=VirtualNetwork;
     end;

     // One server on two addresses and two ports, which is what RFC 5780 asks of a server that is to
     // be usable for behavior discovery - and at the same time exactly the three combinations the
     // mapping detection needs. It reports what it actually sees, so the translation is visible.
     BehaviorServer:=TRNLTestSTUNBehaviorServer.Create(Instance,Network,
                                                         Servers[0].Host,Servers[1].Host,
                                                         STUN_PORT_A,STUN_PORT_B,
                                                         true);
     try

      Host:=TRNLHost.Create(Instance,Network);
      try
       Host.Address.Host:=Inside.Host;
       Host.Address.Port:=Inside.Port;
       Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

       result:=Host.DetectNATMappingBehavior(Servers,aResult,1000);

      finally
       FreeAndNil(Host);
      end;

     finally
      FreeAndNil(BehaviorServer);
     end;

    finally
     FreeAndNil(NAT);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 end;

 function FilteringNameOf(const aBehavior:TRNLNATFilteringBehavior):TRNLRawByteString;
 begin
  case aBehavior of
   RNL_NAT_FILTERING_BEHAVIOUR_ENDPOINT_INDEPENDENT:begin
    result:='endpoint independent';
   end;
   RNL_NAT_FILTERING_BEHAVIOUR_ADDRESS_DEPENDENT:begin
    result:='address dependent';
   end;
   RNL_NAT_FILTERING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT:begin
    result:='address and port dependent';
   end;
   else begin
    result:='unknown';
   end;
  end;
 end;

 procedure CheckKind(const aBehindNAT:boolean;
                     const aKind:TRNLTestNATKind;
                     const aExpected:TRNLNATMappingBehavior;
                     const aExpectedFiltering:TRNLNATFilteringBehavior;
                     const aWhat:TRNLRawByteString;
                     const aExpectRFC5780:boolean=true);
 var DetectionResult:TRNLNATDetectionResult;
 begin
  if not Check(Detect(aBehindNAT,aKind,DetectionResult),aWhat+': a server answers at all') then begin
   exit;
  end;
  Info(aWhat+': seen as '+TRNLRawByteString(DetectionResult.MappedAddress.ToString)+
       ' while bound to '+TRNLRawByteString(DetectionResult.LocalAddress.ToString)+
       ', '+TRNLRawByteString(IntToStr(DetectionResult.CountAnsweringServers))+
       ' server(s) answered, mapping is '+NameOf(DetectionResult.Behavior)+
       ', filtering is '+FilteringNameOf(DetectionResult.FilteringBehavior));
  Check(DetectionResult.Behavior=aExpected,
        aWhat+': mapping has to come out as '+NameOf(aExpected)+
        ', not as '+NameOf(DetectionResult.Behavior));
  // The filtering half needs a server which can answer from somewhere else, so this also asserts that
  // the client noticed it could. Not asked at all where there is no nat: with the socket seen under
  // its own address there is nothing filtering, and two probes to establish that would be wasted.
  Check(DetectionResult.SupportsRFC5780=aExpectRFC5780,
        aWhat+': whether the other address was probed for has to match what the case calls for');
  Check(DetectionResult.FilteringBehavior=aExpectedFiltering,
        aWhat+': filtering has to come out as '+FilteringNameOf(aExpectedFiltering)+
        ', not as '+FilteringNameOf(DetectionResult.FilteringBehavior));
 end;

begin

 TestBegin('the nat mapping behavior is detected for every simulated nat kind');
 Watchdog:=TRNLTestWatchdog.Create('nat mapping detection',180000);
 try

  // No NAT at all: the socket is seen under the address it is bound to, and nothing else in the
  // detection may claim otherwise
  CheckKind(false,RNL_TEST_NAT_FULL_CONE,RNL_NAT_MAPPING_BEHAVIOUR_NONE,
            RNL_NAT_FILTERING_BEHAVIOUR_ENDPOINT_INDEPENDENT,'without a nat',false);

  // The three restricting kinds differ in what they let back in, not in how they map, so the mapping
  // has to come out the same for all three and the filtering has to come out different for each. That
  // is the whole point of running all of them, and it is what tells the two halves apart.
  CheckKind(true,RNL_TEST_NAT_FULL_CONE,
            RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT,
            RNL_NAT_FILTERING_BEHAVIOUR_ENDPOINT_INDEPENDENT,'full cone');
  CheckKind(true,RNL_TEST_NAT_ADDRESS_RESTRICTED,
            RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT,
            RNL_NAT_FILTERING_BEHAVIOUR_ADDRESS_DEPENDENT,'address restricted');
  CheckKind(true,RNL_TEST_NAT_PORT_RESTRICTED,
            RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT,
            RNL_NAT_FILTERING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT,'port restricted');

  // The symmetric one hands out a fresh external port per destination host and port, so the third
  // server is what separates it from a merely address dependent one
  CheckKind(true,RNL_TEST_NAT_SYMMETRIC,
            RNL_NAT_MAPPING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT,
            RNL_NAT_FILTERING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT,'symmetric');

  // And what all of that is for: saying beforehand whether a direct connection is worth trying
  Check(TRNLNATUtils.PredictHolePunchingViability(RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT,
                                                  RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT)=
        RNL_HOLE_PUNCHING_VIABILITY_GOOD,
        'two nats which keep one mapping per socket are the good case');

  Check(TRNLNATUtils.PredictHolePunchingViability(RNL_NAT_MAPPING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT,
                                                  RNL_NAT_MAPPING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT)=
        RNL_HOLE_PUNCHING_VIABILITY_HOPELESS,
        'two which do not are the case a relay exists for');

  Check(TRNLNATUtils.PredictHolePunchingViability(RNL_NAT_MAPPING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT,
                                                  RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT)=
        RNL_HOLE_PUNCHING_VIABILITY_POOR,
        'one of each is worth a try, but only from the right side');

  Check(TRNLNATUtils.PredictHolePunchingViability(RNL_NAT_MAPPING_BEHAVIOUR_NONE,
                                                  RNL_NAT_MAPPING_BEHAVIOUR_ADDRESS_AND_PORT_DEPENDENT)=
        RNL_HOLE_PUNCHING_VIABILITY_DIRECT,
        'and a side without a nat is reachable whatever the other one does');

  Check(TRNLNATUtils.PredictHolePunchingViability(RNL_NAT_MAPPING_BEHAVIOUR_UNKNOWN,
                                                  RNL_NAT_MAPPING_BEHAVIOUR_ENDPOINT_INDEPENDENT)=
        RNL_HOLE_PUNCHING_VIABILITY_UNKNOWN,
        'while one unknown side makes the whole prediction unknown');

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// One socket per interface, and pairing candidates with all of them
// ---------------------------------------------------------------------------------------

// A host used to bind one socket per address family, so "which socket does this leave over" had one
// answer and there was nothing to pair. With one socket per interface there are as many answers as
// there are interfaces, and two things follow that were not true before.
//
// The first is the fan out. A path exists between one local socket and one remote candidate, not
// between a host and an address, so every combination of the two is worth trying - what ICE calls a
// candidate pair. A remote candidate reachable only over the second interface is only found by
// sending to it from there.
//
// The second is the answer. A peer whose handshake ran over one socket has to keep using it: with
// several sockets of the same family, picking one by family again could pick a different one, and the
// counter side is waiting for the answer on the mapping the question created. That is invisible with
// one socket per family, which is why it is worth a test of its own.
//
// The bystander is what makes the fan out observable: it counts how many distinct source addresses
// datagrams reached it from, and with two local sockets that has to be two.
procedure TestOneSocketPerInterfaceIsPairedWithEveryCandidate;
const FIRST_LOCAL_HOST='127.0.0.1';
      SECOND_LOCAL_HOST='127.0.0.2';
      LOCAL_PORT=18600;
      SERVER_HOST='127.0.0.3';
      SERVER_PORT=18601;
      BYSTANDER_HOST='127.0.0.4';
      BYSTANDER_PORT=18602;
      BYSTANDER_PROTOCOL_ID=TRNLUInt64($0f0f0f0f0f0f0f0f);
      MESSAGE_COUNT=4;
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    Client,Server,Bystander:TRNLHost;
    FirstLocal,SecondLocal,ServerAddress,BystanderAddress:TRNLAddress;
    Candidates:TRNLCandidates;
    Peer:TRNLPeer;
    Event:TRNLHostEvent;
    StartTime:TRNLTime;
    Index:TRNLSizeInt;
    Connected:boolean;
    SeenAtServer:TRNLAddress;
    CountServerReceived:TRNLSizeInt;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  VirtualNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

 procedure Pump(const aMilliseconds:TRNLInt64);
 var Until_:TRNLTime;
 begin
  Until_:=Instance.Time+aMilliseconds;
  repeat
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_CONNECT:begin
      SeenAtServer:=Event.Peer.Address^;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      inc(CountServerReceived);
     end;
     else begin
     end;
    end;
    Event.Free;
   end;
   Event.Free;
   while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    if Event.Type_=RNL_HOST_EVENT_TYPE_PEER_APPROVAL then begin
     Connected:=true;
    end;
    Event.Free;
   end;
   Event.Free;
   while Bystander.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    Event.Free;
   end;
   Event.Free;
   Sleep(1);
  until Instance.Time>=Until_;
 end;

begin

 TestBegin('a host binds one socket per named local address and pairs every candidate with all of them');
 Watchdog:=TRNLTestWatchdog.Create('socket per interface',120000);
 try

  Connected:=false;
  CountServerReceived:=0;
  Candidates:=nil;
  FillChar(SeenAtServer,SizeOf(TRNLAddress),#0);

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

    FirstLocal:=AddressOf(FIRST_LOCAL_HOST,LOCAL_PORT);
    SecondLocal:=AddressOf(SECOND_LOCAL_HOST,LOCAL_PORT);
    ServerAddress:=AddressOf(SERVER_HOST,SERVER_PORT);
    BystanderAddress:=AddressOf(BYSTANDER_HOST,BYSTANDER_PORT);

    Server:=TRNLHost.Create(Instance,FaultInjector);
    try

     Server.Address.Host:=ServerAddress.Host;
     Server.Address.Port:=SERVER_PORT;
     Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     // Answers nothing, because its protocol id is another one. It is only here to count who wrote
     // to it and from where.
     Bystander:=TRNLHost.Create(Instance,FaultInjector);
     try

      Bystander.Address.Host:=BystanderAddress.Host;
      Bystander.Address.Port:=BYSTANDER_PORT;
      Bystander.ProtocolID:=BYSTANDER_PROTOCOL_ID;
      Bystander.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      // From here on every datagram towards the bystander is noted with the address it left from
      FaultInjector.ObserveOutgoingSourceAddressesTo(BystanderAddress);

      Client:=TRNLHost.Create(Instance,FaultInjector);
      try

       // The port comes from the host, the addresses from the list: two sockets, same port, different
       // addresses, which is what binding per interface amounts to
       Client.Address.Host:=FirstLocal.Host;
       Client.Address.Port:=LOCAL_PORT;
       Client.AddLocalAddress(FirstLocal);
       Client.AddLocalAddress(SecondLocal);
       Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

       if not Check(Client.CountSockets=2,
                    'two named local addresses have to give two sockets') then begin
        exit;
       end;

       // Two candidates: one that answers and one that does not. Four pairs over two sockets, and the
       // bystander is the one that shows they were all tried.
       SetLength(Candidates,2);
       for Index:=0 to 1 do begin
        FillChar(Candidates[Index],SizeOf(TRNLCandidate),#0);
        Candidates[Index].Kind:=RNL_CANDIDATE_KIND_HOST;
        Candidates[Index].Priority:=TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_HOST,Index);
       end;
       Candidates[0].Address:=BystanderAddress;
       Candidates[1].Address:=ServerAddress;

       Peer:=Client.ConnectViaCandidates(Candidates);
       if not Check(assigned(Peer),'the attempt can be started') then begin
        exit;
       end;
       Peer.IncRef;
       try

        StartTime:=Instance.Time;
        Event.Initialize;
        try
         repeat
          Pump(10);
         until Connected or (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=4000);

         if Connected and (Peer.CountChannels>0) then begin
          for Index:=1 to MESSAGE_COUNT do begin
           Peer.Channels[0].SendMessageRawByteString(TestMessageText(Index,0));
          end;
         end;

         StartTime:=Instance.Time;
         repeat
          Pump(10);
         until (CountServerReceived>=MESSAGE_COUNT) or
               (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=4000);
        finally
         Event.Free;
        end;

       finally
        Peer.DecRef;
       end;

       Info('sockets '+TRNLRawByteString(IntToStr(Client.CountSockets))+
            ', distinct source addresses at the bystander '+
            TRNLRawByteString(IntToStr(FaultInjector.CountDistinctObservedSourceAddresses))+
            ', connected '+TRNLRawByteString(BoolToStr(Connected,true))+
            ', server saw the client at '+TRNLRawByteString(SeenAtServer.ToString)+
            ' and got '+TRNLRawByteString(IntToStr(CountServerReceived))+' message(s)');

       // The fan out: both sockets were used towards the candidate that never answers, so the
       // bystander was written to from two different addresses
       CheckEqualsInt64(FaultInjector.CountDistinctObservedSourceAddresses,2,
                        'every local socket has to be paired with every remote candidate, so the '+
                        'bystander has to have been written to from both of them');

       Check(Connected,'and the candidate which does answer still gets a connection');

       CheckAtLeastInt64(CountServerReceived,MESSAGE_COUNT,
                         'which then carries payload, so the answer went back out over the socket '+
                         'the handshake had run over');

       // Whichever of the two the handshake settled on, it is one of them and it stayed
       Check(SeenAtServer.Host.Equals(FirstLocal.Host) or SeenAtServer.Host.Equals(SecondLocal.Host),
             'and the server sees the client at one of the two named addresses');

      finally
       FreeAndNil(Client);
      end;

     finally
      FreeAndNil(Bystander);
     end;

    finally
     FreeAndNil(Server);
    end;

    finally
     FreeAndNil(FaultInjector);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// What a candidate list costs
// ---------------------------------------------------------------------------------------

// The candidate list of a connection attempt is not this host's to choose: it arrives over
// whatever signalling brought the two sides together, and the counter side decides what is in it.
// Every entry is an address this host then sends a full handshake packet to, once per repetition
// round, ten times a second, and a handshake packet is padded to 508 bytes so that RNL itself can
// not be used as an amplifier. Fanning out over a list without a bound gives that padding right
// back: a list of addresses which never answer costs this host 508 bytes per entry per round and
// hands every one of those addresses a steady stream it never asked for, for as long as the
// attempt runs, at no cost at all to whoever wrote the list.
//
// So the round serves at most a fixed number of candidates and continues where it left off next
// time. This measures both ends of that: the traffic which leaves this host, and the share of it
// which reaches any single address in the list.
//
// None of the candidates here answers, which is what keeps the fan out running for the whole
// measurement window instead of stopping at the first reply, and is at the same time exactly the
// case worth bounding.
procedure TestCandidateFanOutStaysBoundedForALongCandidateList;
const COUNT_BYSTANDERS=16;
      MAXIMUM_PER_ROUND=4;
      FIRST_BYSTANDER_PORT=18490;
      CLIENT_PORT=18489;
      FAN_OUT_MILLISECONDS=1000;
      // Anything but the one the client uses, so that a bystander counts what arrives and
      // answers none of it
      BYSTANDER_PROTOCOL_ID=TRNLUInt64($1234567890abcdef);
var UnboundedTotal,UnboundedMaximum,BoundedTotal,BoundedMaximum:TRNLUInt64;
    Watchdog:TRNLTestWatchdog;

 procedure Run(const aMaximumPerRound:TRNLSizeInt;
               out aTotal,aMaximum:TRNLUInt64);
 var Instance:TRNLInstance;
     Network:TRNLVirtualNetwork;
     Client:TRNLHost;
     Bystanders:array of TRNLHost;
     Candidates:TRNLCandidates;
     Address:TRNLAddress;
     Peer:TRNLPeer;
     Event:TRNLHostEvent;
     StartTime:TRNLTime;
     Index:TRNLSizeInt;
 begin

  aTotal:=0;
  aMaximum:=0;

  Bystanders:=nil;
  Candidates:=nil;

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try

    SetLength(Bystanders,COUNT_BYSTANDERS);
    for Index:=0 to COUNT_BYSTANDERS-1 do begin
     Bystanders[Index]:=nil;
    end;
    try

     FillChar(Address,SizeOf(TRNLAddress),#0);
     Network.AddressSetHost(Address,'127.0.0.1');

     SetLength(Candidates,COUNT_BYSTANDERS);
     for Index:=0 to COUNT_BYSTANDERS-1 do begin
      Bystanders[Index]:=TRNLHost.Create(Instance,Network);
      Bystanders[Index].Address.Host:=Address.Host;
      Bystanders[Index].Address.Port:=FIRST_BYSTANDER_PORT+Index;
      Bystanders[Index].ProtocolID:=BYSTANDER_PROTOCOL_ID;
      Bystanders[Index].Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
      FillChar(Candidates[Index],SizeOf(TRNLCandidate),#0);
      Candidates[Index].Address:=Address;
      Candidates[Index].Address.Port:=FIRST_BYSTANDER_PORT+Index;
      Candidates[Index].Kind:=RNL_CANDIDATE_KIND_HOST;
      Candidates[Index].Priority:=TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_HOST,Index);
     end;

     Client:=TRNLHost.Create(Instance,Network);
     try

      Client.Address.Host:=Address.Host;
      Client.Address.Port:=CLIENT_PORT;
      Client.MaximumCandidatesPerHandshakeRound:=aMaximumPerRound;
      Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      Peer:=Client.ConnectViaCandidates(Candidates);
      if assigned(Peer) then begin
       Peer.IncRef;
       try

        StartTime:=Instance.Time;
        Event.Initialize;
        try
         repeat
          while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
           Event.Free;
          end;
          for Index:=0 to COUNT_BYSTANDERS-1 do begin
           while Bystanders[Index].Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
            Event.Free;
           end;
          end;
          Sleep(1);
         until TRNLTime.RelativeDifference(Instance.Time,StartTime)>=FAN_OUT_MILLISECONDS;
        finally
         Event.Free;
        end;

       finally
        Peer.DecRef;
       end;
      end;

      for Index:=0 to COUNT_BYSTANDERS-1 do begin
       inc(aTotal,Bystanders[Index].TotalReceivedData);
       if aMaximum<Bystanders[Index].TotalReceivedData then begin
        aMaximum:=Bystanders[Index].TotalReceivedData;
       end;
      end;

     finally
      FreeAndNil(Client);
     end;

    finally
     for Index:=0 to COUNT_BYSTANDERS-1 do begin
      FreeAndNil(Bystanders[Index]);
     end;
     Bystanders:=nil;
     Candidates:=nil;
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 end;

begin

 TestBegin('fanning out over a long candidate list stays bounded');
 Watchdog:=TRNLTestWatchdog.Create('candidate fan out cost',120000);
 try

  Run(0,UnboundedTotal,UnboundedMaximum);
  Run(MAXIMUM_PER_ROUND,BoundedTotal,BoundedMaximum);

  Info('candidates: '+TRNLRawByteString(IntToStr(COUNT_BYSTANDERS))+
       ', none of them answering, over '+TRNLRawByteString(IntToStr(FAN_OUT_MILLISECONDS))+' ms');
  Info('without a bound: '+TRNLRawByteString(IntToStr(UnboundedTotal))+
       ' bytes in total, at most '+TRNLRawByteString(IntToStr(UnboundedMaximum))+
       ' bytes at a single address');
  Info('at most '+TRNLRawByteString(IntToStr(MAXIMUM_PER_ROUND))+
       ' per round: '+TRNLRawByteString(IntToStr(BoundedTotal))+
       ' bytes in total, at most '+TRNLRawByteString(IntToStr(BoundedMaximum))+
       ' bytes at a single address');

  if not Check(UnboundedTotal>0,'the unbounded run has to have produced traffic at all') then begin
   exit;
  end;

  // Four out of sixteen per round, so a quarter is what is expected; halved is the assertion, which
  // leaves room for a round more or less on either side without turning this into a timing test
  CheckAtMostInt64(BoundedTotal,UnboundedTotal div 2,
                   'the bound has to show in what leaves the host');

  CheckAtMostInt64(BoundedMaximum,UnboundedMaximum div 2,
                   'and in what any single address in the list gets to see');

  // Every entry still has to be reached, just spread over rounds, because one of them may well be
  // the address the connection is actually going to come up on
  CheckAtLeastInt64(BoundedTotal,TRNLInt64(COUNT_BYSTANDERS)*RNL_TEST_HANDSHAKE_PACKET_SIZE,
                    'and every candidate still has to have been served at least once');

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Streaming a hash and the key length boundary of HMAC
// ---------------------------------------------------------------------------------------

// The self tests of the hashes check digests against the published vectors, all of them in one
// Update call. That leaves the two places where such an implementation actually breaks untouched.
//
// The first is the block boundary. Update takes a message in three phases - bytes until the word
// boundary, then whole words, then the remainder - and each phase has to hand a full block over to
// the compression function at exactly the right moment. Fed in one lump that logic is barely
// exercised; fed in chunks of one, three or sixty five bytes it is exercised in every state it can
// be in. Since the digest must not depend on how the message was cut up, the one shot digest is the
// reference and no external vector is needed.
//
// The second is the key handling of HMAC. RFC 2104 replaces a key longer than one block by its own
// digest and zero pads a shorter one, so at exactly the block size the behavior changes. Both
// sides of that are checked without an external vector too: a key of 65 bytes has to give the same
// result as its digest used as the key, and a key of 64 bytes must not.
procedure TestHashesStreamInChunksAndHMACHandlesKeyLengths;
const MESSAGE_SIZE=1000;
      CHUNK_SIZES:array[0..5] of TRNLSizeInt=(1,3,7,63,64,65);
var Watchdog:TRNLTestWatchdog;
    Message_:array[0..MESSAGE_SIZE-1] of TRNLUInt8;
    Index:TRNLSizeInt;

 // Whatever the chunk size, the digest has to be the one of the whole message
 procedure CheckSHA256Streaming;
 var OneShot,Streamed:TRNLSHA256Hash;
     Context:TRNLSHA256Context;
     ChunkIndex,Position,Chunk:TRNLSizeInt;
     AllMatched:boolean;
 begin
  TRNLSHA256.Process(OneShot,Message_,SizeOf(Message_));
  AllMatched:=true;
  for ChunkIndex:=Low(CHUNK_SIZES) to High(CHUNK_SIZES) do begin
   Context.Initialize;
   Position:=0;
   while Position<SizeOf(Message_) do begin
    Chunk:=CHUNK_SIZES[ChunkIndex];
    if Chunk>(TRNLSizeInt(SizeOf(Message_))-Position) then begin
     Chunk:=TRNLSizeInt(SizeOf(Message_))-Position;
    end;
    Context.Update(Message_[Position],Chunk);
    inc(Position,Chunk);
   end;
   Context.Finalize(Streamed);
   if not TRNLMemory.SecureIsEqual(Streamed,OneShot,SizeOf(TRNLSHA256Hash)) then begin
    AllMatched:=false;
    Info('sha256 differs at a chunk size of '+TRNLRawByteString(IntToStr(CHUNK_SIZES[ChunkIndex])));
   end;
  end;
  Check(AllMatched,'sha256 has to give the same digest however the message is cut up');
 end;

 procedure CheckSHA1Streaming;
 var OneShot,Streamed:TRNLSHA1Hash;
     Context:TRNLSHA1Context;
     ChunkIndex,Position,Chunk:TRNLSizeInt;
     AllMatched:boolean;
 begin
  TRNLSHA1.Process(OneShot,Message_,SizeOf(Message_));
  AllMatched:=true;
  for ChunkIndex:=Low(CHUNK_SIZES) to High(CHUNK_SIZES) do begin
   Context.Initialize;
   Position:=0;
   while Position<SizeOf(Message_) do begin
    Chunk:=CHUNK_SIZES[ChunkIndex];
    if Chunk>(TRNLSizeInt(SizeOf(Message_))-Position) then begin
     Chunk:=TRNLSizeInt(SizeOf(Message_))-Position;
    end;
    Context.Update(Message_[Position],Chunk);
    inc(Position,Chunk);
   end;
   Context.Finalize(Streamed);
   if not TRNLMemory.SecureIsEqual(Streamed,OneShot,SizeOf(TRNLSHA1Hash)) then begin
    AllMatched:=false;
    Info('sha1 differs at a chunk size of '+TRNLRawByteString(IntToStr(CHUNK_SIZES[ChunkIndex])));
   end;
  end;
  Check(AllMatched,'and so does sha1');
 end;

 procedure CheckMD5Streaming;
 var OneShot,Streamed:TRNLMD5Hash;
     Context:TRNLMD5Context;
     ChunkIndex,Position,Chunk:TRNLSizeInt;
     AllMatched:boolean;
 begin
  TRNLMD5.Process(OneShot,Message_,SizeOf(Message_));
  AllMatched:=true;
  for ChunkIndex:=Low(CHUNK_SIZES) to High(CHUNK_SIZES) do begin
   Context.Initialize;
   Position:=0;
   while Position<SizeOf(Message_) do begin
    Chunk:=CHUNK_SIZES[ChunkIndex];
    if Chunk>(TRNLSizeInt(SizeOf(Message_))-Position) then begin
     Chunk:=TRNLSizeInt(SizeOf(Message_))-Position;
    end;
    Context.Update(Message_[Position],Chunk);
    inc(Position,Chunk);
   end;
   Context.Finalize(Streamed);
   if not TRNLMemory.SecureIsEqual(Streamed,OneShot,SizeOf(TRNLMD5Hash)) then begin
    AllMatched:=false;
    Info('md5 differs at a chunk size of '+TRNLRawByteString(IntToStr(CHUNK_SIZES[ChunkIndex])));
   end;
  end;
  Check(AllMatched,'and md5, which is the one reading its words the other way round');
 end;

 procedure CheckHMACKeyLengthBoundary;
 var ShortKey:array[0..63] of TRNLUInt8;
     LongKey:array[0..64] of TRNLUInt8;
     DigestOfLongKey,DigestOfShortKey:TRNLSHA256Hash;
     WithLongKey,WithItsDigest,WithShortKey,WithShortKeyDigest:TRNLSHA256Hash;
     KeyIndex:TRNLSizeInt;
 begin

  // Two keys which differ in length by one, right across the block size
  for KeyIndex:=0 to SizeOf(LongKey)-1 do begin
   LongKey[KeyIndex]:=TRNLUInt8($a0+(KeyIndex and $0f));
  end;
  Move(LongKey[0],ShortKey[0],SizeOf(ShortKey));

  TRNLSHA256.Process(DigestOfLongKey,LongKey,SizeOf(LongKey));
  TRNLSHA256.Process(DigestOfShortKey,ShortKey,SizeOf(ShortKey));

  TRNLHMACSHA256.Process(WithLongKey,LongKey,SizeOf(LongKey),Message_,SizeOf(Message_));
  TRNLHMACSHA256.Process(WithItsDigest,DigestOfLongKey,SizeOf(DigestOfLongKey),Message_,SizeOf(Message_));
  TRNLHMACSHA256.Process(WithShortKey,ShortKey,SizeOf(ShortKey),Message_,SizeOf(Message_));
  TRNLHMACSHA256.Process(WithShortKeyDigest,DigestOfShortKey,SizeOf(DigestOfShortKey),Message_,SizeOf(Message_));

  Check(TRNLMemory.SecureIsEqual(WithLongKey,WithItsDigest,SizeOf(TRNLSHA256Hash)),
        'a key of 65 bytes has to stand in for its own digest, since that is what rfc 2104 says '+
        'happens to a key longer than one block');

  Check(not TRNLMemory.SecureIsEqual(WithShortKey,WithShortKeyDigest,SizeOf(TRNLSHA256Hash)),
        'while a key of 64 bytes is used as it is, so the boundary really sits at the block size '+
        'and not one byte to either side of it');

 end;

 // The one shot HMAC is now the shortest possible use of the streaming one, and HKDF is the reason
 // the streaming one exists: every block it expands is the previous block, then the info, then a
 // counter byte, which is three pieces and never one buffer. So the MAC must not depend on where
 // the message was cut, and it must be the same MAC the one shot form gives.
 procedure CheckHMACStreaming;
 var OneShot,Streamed:TRNLSHA256Hash;
     Context:TRNLHMACContext;
     Key:array[0..15] of TRNLUInt8;
     ChunkIndex,Position,Chunk:TRNLSizeInt;
     AllMatched:boolean;
 begin
  for ChunkIndex:=0 to SizeOf(Key)-1 do begin
   Key[ChunkIndex]:=TRNLUInt8($5a+ChunkIndex);
  end;
  TRNLHMACSHA256.Process(OneShot,Key,SizeOf(Key),Message_,SizeOf(Message_));
  AllMatched:=true;
  for ChunkIndex:=Low(CHUNK_SIZES) to High(CHUNK_SIZES) do begin
   if not Context.Initialize(TRNLSHA256.Descriptor,Key,SizeOf(Key)) then begin
    AllMatched:=false;
    break;
   end;
   Position:=0;
   while Position<SizeOf(Message_) do begin
    Chunk:=CHUNK_SIZES[ChunkIndex];
    if Chunk>(TRNLSizeInt(SizeOf(Message_))-Position) then begin
     Chunk:=TRNLSizeInt(SizeOf(Message_))-Position;
    end;
    Context.Update(Message_[Position],Chunk);
    inc(Position,Chunk);
   end;
   if not Context.Finalize(Streamed) then begin
    AllMatched:=false;
    break;
   end;
   if not TRNLMemory.SecureIsEqual(Streamed,OneShot,SizeOf(TRNLSHA256Hash)) then begin
    AllMatched:=false;
    Info('hmac-sha256 differs at a chunk size of '+TRNLRawByteString(IntToStr(CHUNK_SIZES[ChunkIndex])));
   end;
  end;
  Check(AllMatched,'and hmac itself, whose message arrives in pieces as soon as hkdf is the one '+
                   'feeding it');
 end;

begin

 TestBegin('the hashes stream in chunks and hmac handles every key length');
 Watchdog:=TRNLTestWatchdog.Create('hash streaming',60000);
 try

  // Something that is not all the same byte, so that a chunk landing in the wrong place shows
  for Index:=0 to SizeOf(Message_)-1 do begin
   Message_[Index]:=TRNLUInt8((Index*7) xor (Index shr 3));
  end;

  Info('message of '+TRNLRawByteString(IntToStr(MESSAGE_SIZE))+
       ' bytes, fed in chunks of 1, 3, 7, 63, 64 and 65 bytes');

  CheckSHA256Streaming;
  CheckSHA1Streaming;
  CheckMD5Streaming;
  CheckHMACKeyLengthBoundary;
  CheckHMACStreaming;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// HKDF, past where the published vectors reach
// ---------------------------------------------------------------------------------------

// TRNLHKDF.SelfTest runs the three RFC 5869 cases and TRNLTLS13KeySchedule.SelfTest the RFC 8448
// one. Those are the anchors: they say the arithmetic and the HkdfLabel wire format agree with
// something built elsewhere. What they cannot say is anything about the lengths they do not use, and
// there are three such places.
//
// The block boundary. An output is cut out of a chain of blocks of hash size, and both vector
// lengths, 42 and 82 bytes, happen to end in the middle of a block. A copy which is one byte out at
// a block edge, or one which writes a whole final block instead of the remainder, survives both.
//
// The ceiling. The counter which keeps the blocks apart is one byte starting at one, so 255 blocks
// is the whole of what can ever be derived. One byte past it the counter would wrap and silently
// hand out the first block a second time. The vectors stop at 82 bytes, three blocks in.
//
// The two length fields of HkdfLabel. The pinned vector has a seven byte label and a thirty two byte
// context, so it holds for exactly one point of a plane.
procedure TestHKDFStretchesAndRefusesPastTheVectors;
const REFERENCE_SIZE=96;
      // 255 blocks of thirty two bytes, which is everything one counter byte reaches
      CEILING_SIZE=255*32;
      // The six byte prefix travels inside label<7..255>, so a caller's own label ends at 249
      MAXIMUM_LABEL_SIZE=249;
      MAXIMUM_CONTEXT_SIZE=255;
var Watchdog:TRNLTestWatchdog;
    Secret:array[0..31] of TRNLUInt8;
    InfoBytes:array[0..9] of TRNLUInt8;
    Index:TRNLSizeInt;

 // Every output length has to be the front of the longest one, because the blocks a length is cut
 // out of do not depend on how much was asked for. The tail of the buffer is checked as well, since
 // a final block copied whole rather than cut would run past what the caller offered.
 procedure CheckEveryLengthIsTheFrontOfTheLongest;
 var Reference,Shorter:array[0..REFERENCE_SIZE-1] of TRNLUInt8;
     Size,TailIndex:TRNLSizeInt;
     AllMatched,TailUntouched:boolean;
 begin
  AllMatched:=TRNLHKDF.Expand(TRNLSHA256.Descriptor,Reference,SizeOf(Reference),
                              Secret,SizeOf(Secret),InfoBytes,SizeOf(InfoBytes));
  if AllMatched then begin
   for Size:=1 to REFERENCE_SIZE do begin
    FillChar(Shorter,SizeOf(Shorter),#0);
    if not (TRNLHKDF.Expand(TRNLSHA256.Descriptor,Shorter,Size,
                            Secret,SizeOf(Secret),InfoBytes,SizeOf(InfoBytes)) and
            TRNLMemory.SecureIsEqual(Shorter,Reference,Size)) then begin
     AllMatched:=false;
     Info('hkdf differs at an output length of '+TRNLRawByteString(IntToStr(Size)));
    end;
    TailUntouched:=true;
    for TailIndex:=Size to REFERENCE_SIZE-1 do begin
     if Shorter[TailIndex]<>0 then begin
      TailUntouched:=false;
     end;
    end;
    if not TailUntouched then begin
     AllMatched:=false;
     Info('hkdf wrote past the '+TRNLRawByteString(IntToStr(Size))+' bytes it was asked for');
    end;
   end;
  end;
  Check(AllMatched,'every hkdf output length from 1 to 96 bytes has to be the front of the 96 byte '+
                   'one and has to stop where it was told to, which is what says the block '+
                   'boundaries at 32 and 64 are cut in the right place');
 end;

 // 255 blocks is the ceiling, and past it the answer has to be no rather than a wrapped counter
 procedure CheckTheCeilingIsWhereTheCounterEnds;
 var AtTheCeiling:array[0..CEILING_SIZE-1] of TRNLUInt8;
     PastIt:array[0..CEILING_SIZE] of TRNLUInt8;
 begin
  Check(TRNLHKDF.Expand(TRNLSHA256.Descriptor,AtTheCeiling,CEILING_SIZE,
                        Secret,SizeOf(Secret),InfoBytes,SizeOf(InfoBytes)),
        '255 blocks of hash size is what one counter byte reaches, so 8160 bytes still has to come '+
        'out');
  Check(not TRNLHKDF.Expand(TRNLSHA256.Descriptor,PastIt,CEILING_SIZE+1,
                            Secret,SizeOf(Secret),InfoBytes,SizeOf(InfoBytes)),
        'and one byte more has to be refused, since a counter which wrapped would quietly hand out '+
        'the first block a second time');
 end;

 // Both length fields of HkdfLabel are one byte wide, and a length which is truncated into one is a
 // length which then disagrees with what follows it
 procedure CheckTheLabelAndContextBoundaries;
 var Output:TRNLSHA256Hash;
     ContextBytes:array[0..MAXIMUM_CONTEXT_SIZE] of TRNLUInt8;
     LongestLabel,OneTooLong:TRNLRawByteString;
 begin
  FillChar(ContextBytes,SizeOf(ContextBytes),#$5a);
  LongestLabel:=TRNLRawByteString(StringOfChar('x',MAXIMUM_LABEL_SIZE));
  OneTooLong:=TRNLRawByteString(StringOfChar('x',MAXIMUM_LABEL_SIZE+1));
  Check(TRNLTLS13KeySchedule.ExpandLabel(TRNLSHA256.Descriptor,Output,SizeOf(Output),
                                         Secret,SizeOf(Secret),LongestLabel,
                                         ContextBytes,MAXIMUM_CONTEXT_SIZE),
        'a label of 249 bytes plus the six byte prefix fills the 255 its field holds, so that and a '+
        'context of 255 both have to be accepted');
  Check(not TRNLTLS13KeySchedule.ExpandLabel(TRNLSHA256.Descriptor,Output,SizeOf(Output),
                                             Secret,SizeOf(Secret),OneTooLong,
                                             ContextBytes,MAXIMUM_CONTEXT_SIZE),
        'while one byte more of label has to be refused rather than truncated into a length field');
  Check(not TRNLTLS13KeySchedule.ExpandLabel(TRNLSHA256.Descriptor,Output,SizeOf(Output),
                                             Secret,SizeOf(Secret),LongestLabel,
                                             ContextBytes,MAXIMUM_CONTEXT_SIZE+1),
        'and so does one byte more of context');
  Check(not TRNLTLS13KeySchedule.ExpandLabel(TRNLSHA256.Descriptor,Output,SizeOf(Output),
                                             Secret,SizeOf(Secret),'',
                                             ContextBytes,MAXIMUM_CONTEXT_SIZE),
        'an empty label too, since the field starts at seven and the prefix alone is six');
 end;

 // The RFC 8448 vector pins one point of the plane. This walks twenty more, against the structure
 // laid out here rather than by the library, so that a disagreement about where a length byte goes
 // shows up somewhere other than at the one length which happens to be pinned.
 procedure CheckTheLabelStructureAtOtherLengths;
 const LABEL_SIZES:array[0..4] of TRNLSizeInt=(1,7,8,128,MAXIMUM_LABEL_SIZE);
       CONTEXT_SIZES:array[0..3] of TRNLSizeInt=(0,1,32,MAXIMUM_CONTEXT_SIZE);
       PREFIX:array[0..5] of AnsiChar=('t','l','s','1','3',' ');
 var FromExpandLabel,FromHandBuilt:TRNLSHA256Hash;
     HandBuilt:array[0..((2+1+255)+(1+255))-1] of TRNLUInt8;
     ContextBytes:array[0..MAXIMUM_CONTEXT_SIZE-1] of TRNLUInt8;
     Label_:TRNLRawByteString;
     LabelIndex,ContextIndex,Size:TRNLSizeInt;
     AllMatched:boolean;
 begin
  for Size:=0 to SizeOf(ContextBytes)-1 do begin
   ContextBytes[Size]:=TRNLUInt8((Size*11) xor $3c);
  end;
  AllMatched:=true;
  for LabelIndex:=Low(LABEL_SIZES) to High(LABEL_SIZES) do begin
   Label_:=TRNLRawByteString(StringOfChar('q',LABEL_SIZES[LabelIndex]));
   for ContextIndex:=Low(CONTEXT_SIZES) to High(CONTEXT_SIZES) do begin
    // struct { uint16 length; opaque label<7..255>; opaque context<0..255>; }
    HandBuilt[0]:=0;
    HandBuilt[1]:=TRNLUInt8(SizeOf(TRNLSHA256Hash));
    HandBuilt[2]:=TRNLUInt8(SizeOf(PREFIX)+LABEL_SIZES[LabelIndex]);
    Move(PREFIX[0],HandBuilt[3],SizeOf(PREFIX));
    Move(Label_[1],HandBuilt[3+SizeOf(PREFIX)],LABEL_SIZES[LabelIndex]);
    Size:=(3+SizeOf(PREFIX))+LABEL_SIZES[LabelIndex];
    HandBuilt[Size]:=TRNLUInt8(CONTEXT_SIZES[ContextIndex]);
    inc(Size);
    if CONTEXT_SIZES[ContextIndex]>0 then begin
     Move(ContextBytes[0],HandBuilt[Size],CONTEXT_SIZES[ContextIndex]);
     inc(Size,CONTEXT_SIZES[ContextIndex]);
    end;
    if not (TRNLTLS13KeySchedule.ExpandLabel(TRNLSHA256.Descriptor,
                                             FromExpandLabel,SizeOf(FromExpandLabel),
                                             Secret,SizeOf(Secret),Label_,
                                             ContextBytes,CONTEXT_SIZES[ContextIndex]) and
            TRNLHKDF.Expand(TRNLSHA256.Descriptor,
                            FromHandBuilt,SizeOf(FromHandBuilt),
                            Secret,SizeOf(Secret),HandBuilt[0],Size) and
            TRNLMemory.SecureIsEqual(FromExpandLabel,FromHandBuilt,SizeOf(TRNLSHA256Hash))) then begin
     AllMatched:=false;
     Info('hkdf-expand-label differs at a label of '+
          TRNLRawByteString(IntToStr(LABEL_SIZES[LabelIndex]))+' and a context of '+
          TRNLRawByteString(IntToStr(CONTEXT_SIZES[ContextIndex]))+' bytes');
    end;
   end;
  end;
  Check(AllMatched,'hkdf-expand-label has to agree with the same structure laid out by hand, at '+
                   'twenty combinations of label and context length which the one pinned vector '+
                   'does not reach');
 end;

begin

 TestBegin('hkdf stretches across its block boundary and refuses what it cannot derive');
 Watchdog:=TRNLTestWatchdog.Create('hkdf',60000);
 try

  // Not all the same byte, so that a block landing in the wrong place shows
  for Index:=0 to SizeOf(Secret)-1 do begin
   Secret[Index]:=TRNLUInt8((Index*13) xor $a5);
  end;
  for Index:=0 to SizeOf(InfoBytes)-1 do begin
   InfoBytes[Index]:=TRNLUInt8($f0+Index);
  end;

  CheckEveryLengthIsTheFrontOfTheLongest;
  CheckTheCeilingIsWhereTheCounterEnds;
  CheckTheLabelAndContextBoundaries;
  CheckTheLabelStructureAtOtherLengths;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// SP 800-38A, F.2.1 to F.2.6. Each direction starts with the published input, including when
// the four blocks straddle a call boundary and the IV carries the chain into the next call.
procedure TestAESCBC;
const BlockSize=TRNLAES.BlockSize;
      InitialVector:array[0..15] of TRNLUInt8=(
       $00,$01,$02,$03,$04,$05,$06,$07,$08,$09,$0a,$0b,$0c,$0d,$0e,$0f
      );
      PlainText:array[0..63] of TRNLUInt8=(
       $6b,$c1,$be,$e2,$2e,$40,$9f,$96,$e9,$3d,$7e,$11,$73,$93,$17,$2a,
       $ae,$2d,$8a,$57,$1e,$03,$ac,$9c,$9e,$b7,$6f,$ac,$45,$af,$8e,$51,
       $30,$c8,$1c,$46,$a3,$5c,$e4,$11,$e5,$fb,$c1,$19,$1a,$0a,$52,$ef,
       $f6,$9f,$24,$45,$df,$4f,$9b,$17,$ad,$2b,$41,$7b,$e6,$6c,$37,$10
      );
      Key128:array[0..15] of TRNLUInt8=(
       $2b,$7e,$15,$16,$28,$ae,$d2,$a6,$ab,$f7,$15,$88,$09,$cf,$4f,$3c
      );
      Cipher128:array[0..63] of TRNLUInt8=(
       $76,$49,$ab,$ac,$81,$19,$b2,$46,$ce,$e9,$8e,$9b,$12,$e9,$19,$7d,
       $50,$86,$cb,$9b,$50,$72,$19,$ee,$95,$db,$11,$3a,$91,$76,$78,$b2,
       $73,$be,$d6,$b8,$e3,$c1,$74,$3b,$71,$16,$e6,$9e,$22,$22,$95,$16,
       $3f,$f1,$ca,$a1,$68,$1f,$ac,$09,$12,$0e,$ca,$30,$75,$86,$e1,$a7
      );
      Key192:array[0..23] of TRNLUInt8=(
       $8e,$73,$b0,$f7,$da,$0e,$64,$52,$c8,$10,$f3,$2b,$80,$90,$79,$e5,
       $62,$f8,$ea,$d2,$52,$2c,$6b,$7b
      );
      Cipher192:array[0..63] of TRNLUInt8=(
       $4f,$02,$1d,$b2,$43,$bc,$63,$3d,$71,$78,$18,$3a,$9f,$a0,$71,$e8,
       $b4,$d9,$ad,$a9,$ad,$7d,$ed,$f4,$e5,$e7,$38,$76,$3f,$69,$14,$5a,
       $57,$1b,$24,$20,$12,$fb,$7a,$e0,$7f,$a9,$ba,$ac,$3d,$f1,$02,$e0,
       $08,$b0,$e2,$79,$88,$59,$88,$81,$d9,$20,$a9,$e6,$4f,$56,$15,$cd
      );
      Key256:array[0..31] of TRNLUInt8=(
       $60,$3d,$eb,$10,$15,$ca,$71,$be,$2b,$73,$ae,$f0,$85,$7d,$77,$81,
       $1f,$35,$2c,$07,$3b,$61,$08,$d7,$2d,$98,$10,$a3,$09,$14,$df,$f4
      );
      Cipher256:array[0..63] of TRNLUInt8=(
       $f5,$8c,$4c,$04,$d6,$e5,$f1,$ba,$77,$9e,$ab,$fb,$5f,$7b,$fb,$d6,
       $9c,$fc,$4e,$96,$7e,$db,$80,$8d,$67,$9f,$77,$7b,$c6,$70,$2c,$7d,
       $39,$f2,$33,$69,$a9,$d9,$ba,$cf,$a5,$30,$e2,$63,$04,$23,$14,$61,
       $b2,$eb,$05,$e2,$c3,$9b,$e9,$fc,$da,$6c,$19,$07,$8c,$6a,$9d,$1b
      );
var WasInUse:boolean;

 // The four published blocks also serve as the first batch of a longer, in-place operation.
 procedure CheckKey(const aName:TRNLRawByteString;const aKey;const aKeySize:TRNLSizeInt;const aCipherText);
 const Size=SizeOf(PlainText);
 var AES:TRNLAES;
     Vector,Block:array[0..BlockSize-1] of TRNLUInt8;
     Buffer:array[0..(Size+BlockSize)-1] of TRNLUInt8;
     Index:TRNLSizeInt;
 begin
  Check(AES.Initialize(aKey,aKeySize),aName+' accepts the key');

  // The first inverse block precedes the XOR with the initialization vector.
  AES.DecryptBlock(Block,aCipherText);
  for Index:=0 to BlockSize-1 do begin
   Block[Index]:=Block[Index] xor InitialVector[Index];
  end;
  Check(TRNLMemory.SecureIsEqual(Block,PlainText,BlockSize),aName+' inverse block');

  // Out-of-place operation, with independent checks of both returned chaining values.
  Move(InitialVector,Vector,BlockSize);
  Check(AES.EncryptCBC(Buffer,PlainText,Size,Vector) and
        TRNLMemory.SecureIsEqual(Buffer,aCipherText,Size) and
        TRNLMemory.SecureIsEqual(Vector,Buffer[Size-BlockSize],BlockSize),aName+' encryption');
  Move(InitialVector,Vector,BlockSize);
  Check(AES.DecryptCBC(Buffer,aCipherText,Size,Vector) and
        TRNLMemory.SecureIsEqual(Buffer,PlainText,Size) and
        TRNLMemory.SecureIsEqual(Vector,PRNLUInt8Array(@aCipherText)^[Size-BlockSize],BlockSize),
        aName+' decryption');

  // The first call supplies the IV of the remaining three blocks.
  Move(PlainText,Buffer,Size);
  Move(InitialVector,Vector,BlockSize);
  Check(AES.EncryptCBC(Buffer,Buffer,BlockSize,Vector) and
        AES.EncryptCBC(Buffer[BlockSize],Buffer[BlockSize],Size-BlockSize,Vector) and
        TRNLMemory.SecureIsEqual(Buffer,aCipherText,Size),aName+' split encryption in place');
  Move(aCipherText,Buffer,Size);
  Move(InitialVector,Vector,BlockSize);
  Check(AES.DecryptCBC(Buffer,Buffer,BlockSize,Vector) and
        AES.DecryptCBC(Buffer[BlockSize],Buffer[BlockSize],Size-BlockSize,Vector) and
        TRNLMemory.SecureIsEqual(Buffer,PlainText,Size),aName+' split decryption in place');

  // A repeated first ciphertext block at position five now chains to block four.
  Move(aCipherText,Buffer,Size);
  Move(aCipherText,Buffer[Size],BlockSize);
  Move(InitialVector,Vector,BlockSize);
  for Index:=0 to BlockSize-1 do begin
   Block[Index]:=PlainText[Index] xor InitialVector[Index] xor Buffer[Size-BlockSize+Index];
  end;
  Check(AES.DecryptCBC(Buffer,Buffer,SizeOf(Buffer),Vector) and
        TRNLMemory.SecureIsEqual(Buffer,PlainText,Size) and
        TRNLMemory.SecureIsEqual(Buffer[Size],Block,BlockSize) and
        TRNLMemory.SecureIsEqual(Vector,aCipherText,BlockSize),aName+' continuation across batches');

  // Empty input is a no-op. A short tail or a cleared schedule must fail before any write.
  Move(InitialVector,Vector,BlockSize);
  Check(AES.EncryptCBC(Buffer,Buffer,0,Vector) and AES.DecryptCBC(Buffer,Buffer,0,Vector) and
        (not AES.EncryptCBC(Buffer,Buffer,Size-1,Vector)) and
        (not AES.DecryptCBC(Buffer,Buffer,Size-1,Vector)),aName+' block boundaries');
  AES.Clear;
  Check((not AES.EncryptCBC(Buffer,Buffer,Size,Vector)) and
        (not AES.DecryptCBC(Buffer,Buffer,Size,Vector)) and
        TRNLMemory.SecureIsEqual(Buffer,PlainText,Size) and
        TRNLMemory.SecureIsEqual(Vector,InitialVector,BlockSize),aName+' unchanged on failure');
 end;

 // Both encryption paths must agree with the same independent vectors.
 procedure CheckAll(const aPath:TRNLRawByteString);
 begin
  CheckKey(aPath+' AES-128',Key128,SizeOf(Key128),Cipher128);
  CheckKey(aPath+' AES-192',Key192,SizeOf(Key192),Cipher192);
  CheckKey(aPath+' AES-256',Key256,SizeOf(Key256),Cipher256);
 end;

begin
 TestBegin('AES-CBC against SP 800-38A, in place and across calls');
 WasInUse:=TRNLAES.HardwareInUse;
 try
  TRNLAES.UseHardware(false);
  CheckAll('portable');
  if TRNLAES.HardwareAvailable then begin
   TRNLAES.UseHardware(true);
   CheckAll('hardware');
  end;
 finally
  TRNLAES.UseHardware(WasInUse);
  TestEnd;
 end;
end;

// ---------------------------------------------------------------------------------------
// AES-GCM, on the lengths the published test cases do not reach
// ---------------------------------------------------------------------------------------

// TRNLAESGCM.SelfTest carries the eight test cases of the GCM specification. Between them they meet
// four lengths of plaintext and two of associated data, and none of the places where a GCM goes
// wrong: one byte either side of a block, one block either side of the four the bitsliced cipher
// encrypts at once, a padding of a single byte.
//
// The grid here comes from src/tools/makeaesgcmvectors.c, which computes it with OpenSSL. A round
// trip through Encrypt and Decrypt would prove nothing of the sort - both directions share the
// counter, the padding and GHASH, and would agree with each other however wrong all three were.
procedure TestAESGCMAgreesWithASecondImplementation;
const DifferentialCases=400;
      DifferentialMaximumSize=300;
      ThroughputSize=1 shl 22;
var Watchdog:TRNLTestWatchdog;
    WasInUse:boolean;
    Pass:TRNLSizeInt;
    Path:TRNLRawByteString;

 procedure CheckKeySize(const aName:TRNLRawByteString;
                        const aKey;const aKeySize:TRNLSizeInt;
                        const aExpectedCipherText;
                        const aExpectedTags;
                        const aExpectedWrapKeyStream);
 const PlainTextSize=SizeOf(TRNLTestAESGCMVectors.PlainText);
       CountAssociatedDataLengths=Length(TRNLTestAESGCMVectors.AssociatedDataLengths);
       CountPlainTextLengths=Length(TRNLTestAESGCMVectors.PlainTextLengths);
 var GCM:TRNLAESGCM;
     AES:TRNLAES;
     CipherText,Recovered:array[0..PlainTextSize-1] of TRNLUInt8;
     Tag,DamagedTag:array[0..TRNLAESGCM.TagSize-1] of TRNLUInt8;
     CounterBlock,ExpectedCounterBlock:array[0..TRNLAES.BlockSize-1] of TRNLUInt8;
     Zeros,KeyStream:array[0..(2*TRNLAES.BlockSize)-1] of TRNLUInt8;
     AssociatedDataIndex,PlainTextIndex,AssociatedDataSize,Size:TRNLSizeInt;
     CipherTextsMatch,TagsMatch,AllDecrypted,AllRefused,Encrypted:boolean;
     Where:TRNLRawByteString;
 begin

  Check(GCM.Initialize(aKey,aKeySize),aName+': the key has to be accepted');

  Check(GCM.Encrypt(CipherText,Tag,TRNLTestAESGCMVectors.Nonce,
                    TRNLTestAESGCMVectors.AssociatedData,SizeOf(TRNLTestAESGCMVectors.AssociatedData),
                    TRNLTestAESGCMVectors.PlainText,PlainTextSize) and
        TRNLMemory.SecureIsEqual(CipherText,aExpectedCipherText,PlainTextSize),
        aName+': all hundred bytes of ciphertext have to be what OpenSSL made of them - seven '+
        'blocks, so the bitsliced cipher runs one batch of four and one of three, the last of '+
        'them a quarter full');

  CipherTextsMatch:=true;
  TagsMatch:=true;
  AllDecrypted:=true;
  AllRefused:=true;
  for AssociatedDataIndex:=0 to CountAssociatedDataLengths-1 do begin
   AssociatedDataSize:=TRNLTestAESGCMVectors.AssociatedDataLengths[AssociatedDataIndex];
   for PlainTextIndex:=0 to CountPlainTextLengths-1 do begin
    Size:=TRNLTestAESGCMVectors.PlainTextLengths[PlainTextIndex];
    Where:=TRNLRawByteString(IntToStr(AssociatedDataSize))+' bytes of associated data and '+
           TRNLRawByteString(IntToStr(Size))+' of plaintext';
    FillChar(CipherText,SizeOf(CipherText),#0);
    Encrypted:=GCM.Encrypt(CipherText,Tag,TRNLTestAESGCMVectors.Nonce,
                           TRNLTestAESGCMVectors.AssociatedData,AssociatedDataSize,
                           TRNLTestAESGCMVectors.PlainText,Size);
    if not (Encrypted and
            ((Size=0) or TRNLMemory.SecureIsEqual(CipherText,aExpectedCipherText,Size))) then begin
     CipherTextsMatch:=false;
     Info(aName+': the ciphertext differs at '+Where);
    end;
    if not (Encrypted and
            TRNLMemory.SecureIsEqual(Tag,
                                     PRNLUInt8Array(@aExpectedTags)^[((AssociatedDataIndex*CountPlainTextLengths)+PlainTextIndex)*TRNLAESGCM.TagSize],
                                     TRNLAESGCM.TagSize)) then begin
     TagsMatch:=false;
     Info(aName+': the tag differs at '+Where);
    end;
    FillChar(Recovered,SizeOf(Recovered),#0);
    if not (GCM.Decrypt(Recovered,TRNLTestAESGCMVectors.Nonce,Tag,
                        TRNLTestAESGCMVectors.AssociatedData,AssociatedDataSize,
                        CipherText,Size) and
            ((Size=0) or TRNLMemory.SecureIsEqual(Recovered,TRNLTestAESGCMVectors.PlainText,Size))) then begin
     AllDecrypted:=false;
     Info(aName+': the plaintext did not come back at '+Where);
    end;
    Move(Tag,DamagedTag,SizeOf(Tag));
    DamagedTag[0]:=DamagedTag[0] xor 1;
    if GCM.Decrypt(Recovered,TRNLTestAESGCMVectors.Nonce,DamagedTag,
                   TRNLTestAESGCMVectors.AssociatedData,AssociatedDataSize,
                   CipherText,Size) then begin
     AllRefused:=false;
     Info(aName+': a damaged tag was accepted at '+Where);
    end;
   end;
  end;
  Check(CipherTextsMatch,
        aName+': at every length the ciphertext has to be the front of the hundred byte one, '+
        'because counter mode does not depend on how much follows');
  Check(TagsMatch,
        aName+': and every one of the seventy two tags has to be the one OpenSSL computed, which '+
        'is what holds the padding of both inputs and the length block to account at once');
  Check(AllDecrypted,aName+': every one of them has to decrypt back to the plaintext');
  Check(AllRefused,aName+': and every one has to be refused once a bit of its tag is turned over');

  // GCM's inc32 wraps within the last four bytes of the counter block. A counter which carried into
  // the nonce instead would only show after four billion blocks of one message, so this goes to the
  // cipher directly with the counter already at the edge.
  Check(AES.Initialize(aKey,aKeySize),aName+': the key has to be accepted by the cipher as well');
  Move(TRNLTestAESGCMVectors.Nonce,CounterBlock[0],TRNLAESGCM.NonceSize);
  FillChar(CounterBlock[TRNLAESGCM.NonceSize],4,#$ff);
  Move(TRNLTestAESGCMVectors.Nonce,ExpectedCounterBlock[0],TRNLAESGCM.NonceSize);
  TRNLMemoryAccess.StoreBigEndianUInt32(ExpectedCounterBlock[TRNLAESGCM.NonceSize],1);
  FillChar(Zeros,SizeOf(Zeros),#0);
  AES.CounterMode(KeyStream,Zeros,SizeOf(Zeros),CounterBlock);
  Check(TRNLMemory.SecureIsEqual(KeyStream,aExpectedWrapKeyStream,SizeOf(KeyStream)) and
        TRNLMemory.SecureIsEqual(CounterBlock,ExpectedCounterBlock,SizeOf(CounterBlock)),
        aName+': a counter at ffffffff has to come round to zero with the nonce in front of it '+
        'unchanged, and the block handed back has to name the next unused counter');

  GCM.Clear;
  AES.Clear;

 end;


 // The hardware path against the bitsliced one, on inputs neither of them chose: a key, a nonce and
 // lengths drawn from a fixed seed. Every length up to three hundred bytes is met at least once, with
 // associated data of every length up to fifty. Where the processor has no hardware path, both runs
 // are the bitsliced one and the check says nothing - which the info line then says instead.
 procedure CheckHardwareAgreesWithBitsliced;
 var State:TRNLUInt64;
     Key:array[0..31] of TRNLUInt8;
     Nonce:array[0..TRNLAESGCM.NonceSize-1] of TRNLUInt8;
     AssociatedData:array[0..49] of TRNLUInt8;
     PlainText,HardwareCipherText,BitslicedCipherText:array[0..DifferentialMaximumSize-1] of TRNLUInt8;
     HardwareTag,BitslicedTag:array[0..TRNLAESGCM.TagSize-1] of TRNLUInt8;
     GCM:TRNLAESGCM;
     CaseIndex,Index,KeySize,AssociatedDataSize,Size:TRNLSizeInt;
     AllAgree:boolean;
  function NextByte:TRNLUInt8;
  begin
   // Marsaglia's xorshift64, which is all a fixed seed needs to be. Shifts rather than a
   // multiplication, because the overflow checks this suite is built with would trap the wrap a
   // linear congruential generator lives on.
   State:=State xor (State shl 13);
   State:=State xor (State shr 7);
   State:=State xor (State shl 17);
   result:=TRNLUInt8(State shr 56);
  end;
 begin
  State:=TRNLUInt64($5eed1234deadbeef);
  AllAgree:=true;
  for CaseIndex:=0 to DifferentialCases-1 do begin
   if (CaseIndex and 1)=0 then begin
    KeySize:=16;
   end else begin
    KeySize:=32;
   end;
   for Index:=0 to KeySize-1 do begin
    Key[Index]:=NextByte;
   end;
   for Index:=0 to SizeOf(Nonce)-1 do begin
    Nonce[Index]:=NextByte;
   end;
   AssociatedDataSize:=CaseIndex mod (SizeOf(AssociatedData)+1);
   for Index:=0 to AssociatedDataSize-1 do begin
    AssociatedData[Index]:=NextByte;
   end;
   Size:=CaseIndex mod (DifferentialMaximumSize+1);
   for Index:=0 to Size-1 do begin
    PlainText[Index]:=NextByte;
   end;
   TRNLAES.UseHardware(false);
   if not (GCM.Initialize(Key,KeySize) and
           GCM.Encrypt(BitslicedCipherText,BitslicedTag,Nonce,AssociatedData,AssociatedDataSize,
                       PlainText,Size)) then begin
    AllAgree:=false;
   end;
   TRNLAES.UseHardware(true);
   if not (GCM.Initialize(Key,KeySize) and
           GCM.Encrypt(HardwareCipherText,HardwareTag,Nonce,AssociatedData,AssociatedDataSize,
                       PlainText,Size)) then begin
    AllAgree:=false;
   end;
   if not (((Size=0) or TRNLMemory.SecureIsEqual(HardwareCipherText,BitslicedCipherText,Size)) and
           TRNLMemory.SecureIsEqual(HardwareTag,BitslicedTag,SizeOf(HardwareTag))) then begin
    AllAgree:=false;
    Info('the two paths disagree at a key of '+TRNLRawByteString(IntToStr(KeySize))+' bytes, '+
         TRNLRawByteString(IntToStr(AssociatedDataSize))+' bytes of associated data and '+
         TRNLRawByteString(IntToStr(Size))+' of plaintext');
   end;
  end;
  GCM.Clear;
  if TRNLAES.HardwareAvailable then begin
   Info('this processor has the hardware path, so the hardware and the bitsliced path were held '+
        'against each other');
  end else begin
   Info('this processor has no hardware path, so both runs below were the bitsliced one and the '+
        'agreement check is empty here');
  end;
  Check(AllAgree,
        TRNLRawByteString(IntToStr(DifferentialCases))+' messages from a fixed seed have to come out '+
        'byte for byte the same on the hardware path as on the bitsliced one, ciphertext and tag');
 end;

 // Not a check: a timing is not something a test can hold a machine to. It goes in the log because
 // the difference between the two paths is the whole reason the hardware one exists.
 procedure ReportThroughput;
 var Buffer:TRNLUInt8DynamicArray;
     Tag:array[0..TRNLAESGCM.TagSize-1] of TRNLUInt8;
     GCM:TRNLAESGCM;
     Instance:TRNLInstance;
     Start:TRNLTime;
     Elapsed:TRNLInt64;
     UseIt:boolean;
     Text:TRNLRawByteString;
 begin
  Instance:=TRNLInstance.Create;
  try
   SetLength(Buffer,ThroughputSize);
   FillChar(Buffer[0],ThroughputSize,#$5a);
   Text:='';
   for UseIt:=false to true do begin
    TRNLAES.UseHardware(UseIt);
    if UseIt and not TRNLAES.HardwareInUse then begin
     break;
    end;
    GCM.Initialize(TRNLTestAESGCMVectors.Key128,SizeOf(TRNLTestAESGCMVectors.Key128));
    Start:=Instance.Time;
    GCM.Encrypt(Buffer[0],Tag,TRNLTestAESGCMVectors.Nonce,Tag,0,Buffer[0],ThroughputSize);
    Elapsed:=TRNLTime.RelativeDifference(Instance.Time,Start);
    if Elapsed<1 then begin
     Elapsed:=1;
    end;
    if UseIt then begin
     Text:=Text+', hardware ';
    end else begin
     Text:=Text+'bitsliced ';
    end;
    Text:=Text+TRNLRawByteString(IntToStr((TRNLInt64(ThroughputSize)*1000) div (Elapsed*1048576)))+
          ' MB/s';
   end;
   GCM.Clear;
   Info('aes-128-gcm throughput: '+Text);
  finally
   FreeAndNil(Instance);
  end;
 end;

begin

 TestBegin('aes-gcm agrees with a second implementation on the lengths the published vectors miss');
 Watchdog:=TRNLTestWatchdog.Create('aes-gcm',120000);
 WasInUse:=TRNLAES.HardwareInUse;
 try

  // If switching the hardware off did nothing, every pass below that claims to be the bitsliced
  // path would quietly be the hardware one, and the bitsliced path would go untested while
  // everything stayed green
  TRNLAES.UseHardware(false);
  Check(not TRNLAES.HardwareInUse,
        'switching the hardware path off has to take effect, or nothing here tests the bitsliced one');

  // The grid on both paths: the bitsliced one forced, then the default. Without hardware the second
  // pass repeats the first, and the number of checks stays the same everywhere.
  for Pass:=0 to 1 do begin
   TRNLAES.UseHardware(Pass<>0);
   if TRNLAES.HardwareInUse then begin
    Path:='hardware';
   end else begin
    Path:='bitsliced';
   end;
   CheckKeySize('aes-128-gcm, '+Path,
                TRNLTestAESGCMVectors.Key128,SizeOf(TRNLTestAESGCMVectors.Key128),
                TRNLTestAESGCMVectors.CipherText128,
                TRNLTestAESGCMVectors.Tags128,
                TRNLTestAESGCMVectors.WrapKeyStream128);
   CheckKeySize('aes-256-gcm, '+Path,
                TRNLTestAESGCMVectors.Key256,SizeOf(TRNLTestAESGCMVectors.Key256),
                TRNLTestAESGCMVectors.CipherText256,
                TRNLTestAESGCMVectors.Tags256,
                TRNLTestAESGCMVectors.WrapKeyStream256);
  end;

  CheckHardwareAgreesWithBitsliced;
  ReportThroughput;

 finally
  TRNLAES.UseHardware(WasInUse);
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// RSA signatures, at every size a client meets and at the ones which are edges
// ---------------------------------------------------------------------------------------

// TRNLRSA.SelfTest carries RFC 8448, which is one 1024 bit key. The vectors here come from
// src/tools/makersavectors.c, signed by OpenSSL: 2048, 4096 and 8192 bits, 2049 bits - where the PSS
// encoding is a byte shorter than the modulus - and a key with e = 3. And four signatures made with the
// raw private operation on encodings built by hand, each of which one particular kind of lax verifier
// accepts.
procedure TestRSAAgreesWithASecondImplementation;
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    SHA256Digest:TRNLSHA256Hash;
    SHA384Digest:TRNLSHA384Hash;
    SHA512Digest:TRNLSHA512Hash;

 procedure CheckKey(const aName:TRNLRawByteString;const aBits:TRNLSizeInt;
                    const aModulus;const aModulusSize:TRNLSizeInt;const aExponent:TRNLUInt32;
                    const aPKCS1SHA256,aPKCS1SHA384,aPKCS1SHA512;
                    const aPSSSHA256,aPSSSHA384;const aPSSSHA512:PRNLUInt8Array);
 var Key:TRNLRSAPublicKey;
     Exponent:array[0..3] of TRNLUInt8;
     Start:TRNLTime;
     Elapsed:TRNLInt64;
 begin
  TRNLMemoryAccess.StoreBigEndianUInt32(Exponent[0],aExponent);
  Start:=Instance.Time;
  Check(Key.Initialize(aModulus,aModulusSize,Exponent,SizeOf(Exponent)) and
        (Key.ModulusBits=aBits) and (Key.ModulusSize=aModulusSize) and (Key.Exponent=aExponent),
        aName+': the key has to be accepted, with the size and the exponent it has');
  Check(TRNLRSA.VerifyPKCS1v15(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),aPKCS1SHA256,aModulusSize) and
        TRNLRSA.VerifyPKCS1v15(Key,RNL_RSA_HASH_SHA384,SHA384Digest,SizeOf(SHA384Digest),aPKCS1SHA384,aModulusSize) and
        TRNLRSA.VerifyPKCS1v15(Key,RNL_RSA_HASH_SHA512,SHA512Digest,SizeOf(SHA512Digest),aPKCS1SHA512,aModulusSize),
        aName+': the three PKCS#1 v1.5 signatures OpenSSL made, over SHA-256, SHA-384 and SHA-512, have to verify');
  Check(TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),SizeOf(SHA256Digest),aPSSSHA256,aModulusSize) and
        TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA384,SHA384Digest,SizeOf(SHA384Digest),SizeOf(SHA384Digest),aPSSSHA384,aModulusSize) and
        ((not assigned(aPSSSHA512)) or
         TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA512,SHA512Digest,SizeOf(SHA512Digest),SizeOf(SHA512Digest),aPSSSHA512^[0],aModulusSize)),
        aName+': and so do the PSS ones, each with a salt as long as its digest');
  Check((not TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),SizeOf(SHA256Digest),aPKCS1SHA256,aModulusSize)) and
        (not TRNLRSA.VerifyPKCS1v15(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),aPSSSHA256,aModulusSize)) and
        (not TRNLRSA.VerifyPKCS1v15(Key,RNL_RSA_HASH_SHA384,SHA384Digest,SizeOf(SHA384Digest),aPKCS1SHA512,aModulusSize)) and
        (not TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA384,SHA384Digest,SizeOf(SHA384Digest),SizeOf(SHA384Digest),aPSSSHA256,aModulusSize)),
        aName+': and none of them passes for the other scheme or the other digest');
  Elapsed:=TRNLTime.RelativeDifference(Instance.Time,Start);
  Info(aName+': key setup and all of its verifications in '+TRNLRawByteString(IntToStr(Elapsed))+' ms');
  Key.Clear;
 end;

 procedure CheckCrafted;
 var Key:TRNLRSAPublicKey;
     Exponent:array[0..3] of TRNLUInt8;
 begin
  TRNLMemoryAccess.StoreBigEndianUInt32(Exponent[0],TRNLTestRSAVectors.Key2048Exponent);
  Key.Initialize(TRNLTestRSAVectors.Key2048Modulus,SizeOf(TRNLTestRSAVectors.Key2048Modulus),
                 Exponent,SizeOf(Exponent));
  Check(not TRNLRSA.VerifyPKCS1v15(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),
                                   TRNLTestRSAVectors.CraftedPKCS1WithoutNull,
                                   SizeOf(TRNLTestRSAVectors.CraftedPKCS1WithoutNull)),
        'a PKCS#1 v1.5 signature whose DigestInfo leaves out the NULL parameters has to be refused: '+
        'it is a different encoding, and OpenSSL, BoringSSL and Go refuse it too');
  Check(not TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),SizeOf(SHA256Digest),
                              TRNLTestRSAVectors.CraftedPSSWrongTrailer,
                              SizeOf(TRNLTestRSAVectors.CraftedPSSWrongTrailer)),
        'a PSS encoding which ends in 0xbb rather than 0xbc has to be refused, everything else about '+
        'it being genuine');
  // Step 9 of EMSA-PSS-VERIFY clears the bit above emBits after unmasking, so without step 6, which
  // checks it before, this malleated copy of a genuine signature would go through
  Check(not TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),SizeOf(SHA256Digest),
                              TRNLTestRSAVectors.CraftedPSSTopBitSet,
                              SizeOf(TRNLTestRSAVectors.CraftedPSSTopBitSet)),
        'a PSS encoding with the bit above emBits set has to be refused, although unmasking would '+
        'clear that bit and leave a genuine signature behind');
  // Both of these are honest PSS signatures, only with a salt of the wrong length, and the second
  // half of each check says so: with the length they were made with they do verify
  Check((not TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),SizeOf(SHA256Digest),
                               TRNLTestRSAVectors.CraftedPSSNoSalt,
                               SizeOf(TRNLTestRSAVectors.CraftedPSSNoSalt))) and
        TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),0,
                          TRNLTestRSAVectors.CraftedPSSNoSalt,
                          SizeOf(TRNLTestRSAVectors.CraftedPSSNoSalt)),
        'a PSS signature without a salt has to be refused where the salt has to be as long as the '+
        'digest, and accepted where none was asked for');
  Check((not TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),SizeOf(SHA256Digest),
                               TRNLTestRSAVectors.CraftedPSSShortSalt,
                               SizeOf(TRNLTestRSAVectors.CraftedPSSShortSalt))) and
        TRNLRSA.VerifyPSS(Key,RNL_RSA_HASH_SHA256,SHA256Digest,SizeOf(SHA256Digest),20,
                          TRNLTestRSAVectors.CraftedPSSShortSalt,
                          SizeOf(TRNLTestRSAVectors.CraftedPSSShortSalt)),
        'and the same for a salt of twenty bytes: the length is the caller''s to say, never the '+
        'encoding''s');
  Key.Clear;
 end;

 // Every real chain here is signed with SHA-256, so a certificate verifier which took the digest
 // from anywhere but the certificate's own algorithm would pass all of them. These two are signed
 // with SHA-384 and SHA-512 by the 2048 bit key, each by itself.
 procedure CheckCertificateDigests;
 var Certificate384,Certificate512,Certificate1:TRNLX509Certificate;
     Mismatched:array[0..SizeOf(TRNLTestRSAVectors.CertificateSHA1)-1] of TRNLUInt8;
 begin
  Check(Certificate384.Parse(TRNLTestRSAVectors.CertificateSHA384,SizeOf(TRNLTestRSAVectors.CertificateSHA384)) and
        Certificate512.Parse(TRNLTestRSAVectors.CertificateSHA512,SizeOf(TRNLTestRSAVectors.CertificateSHA512)) and
        (Certificate384.SignatureAlgorithm=RNL_X509_SIGNATURE_ALGORITHM_RSA_PKCS1_SHA384) and
        (Certificate512.SignatureAlgorithm=RNL_X509_SIGNATURE_ALGORITHM_RSA_PKCS1_SHA512),
        'certificates signed with sha384WithRSAEncryption and sha512WithRSAEncryption have to parse as '+
        'such');
  Check(TRNLX509.VerifySignature(Certificate384,Certificate384) and
        TRNLX509.VerifySignature(Certificate512,Certificate512),
        'and each has to verify under its own key, with the digest its algorithm names');

  // Old roots sign themselves with SHA-1. Their own signature cannot be checked here and need not
  // be, since a root is trusted for being in the store - but their key has to be usable, or every
  // chain below them fails. Certificate384 is signed by the very same key.
  Check(Certificate1.Parse(TRNLTestRSAVectors.CertificateSHA1,SizeOf(TRNLTestRSAVectors.CertificateSHA1)) and
        (Certificate1.SignatureAlgorithm=RNL_X509_SIGNATURE_ALGORITHM_UNSUPPORTED) and
        Certificate1.HasRSAPublicKey and
        (not TRNLX509.VerifySignature(Certificate1,Certificate1)) and
        TRNLX509.VerifySignature(Certificate384,Certificate1),
        'a certificate signed with sha1WithRSAEncryption has to parse, its own signature has to be '+
        'refused, and its key has to verify what it signed with SHA-384');

  // The algorithm inside the TBSCertificate made md5WithRSAEncryption, the one outside left at
  // sha1WithRSAEncryption: two algorithms this code does not know, which only a comparison of the
  // bytes tells apart. The inner identifier is the first copy of the OID in the encoding.
  Move(TRNLTestRSAVectors.CertificateSHA1,Mismatched,SizeOf(Mismatched));
  Check((Mismatched[20+8]=$05) and (Mismatched[20+7]=$01),
        'the inner algorithm identifier of the SHA-1 certificate has to be where it is expected');
  Mismatched[20+8]:=$04;
  Check(not Certificate1.Parse(Mismatched,SizeOf(Mismatched)),
        'and a certificate whose inner and outer algorithm differ has to be refused, even where '+
        'this code knows neither of them');
 end;

begin

 TestBegin('rsa agrees with a second implementation at every size and refuses the crafted encodings');
 Watchdog:=TRNLTestWatchdog.Create('rsa',120000);
 Instance:=TRNLInstance.Create;
 try

  TRNLSHA256.Process(SHA256Digest,TRNLTestRSAVectors.Message[1],Length(TRNLTestRSAVectors.Message));
  TRNLSHA384.Process(SHA384Digest,TRNLTestRSAVectors.Message[1],Length(TRNLTestRSAVectors.Message));
  TRNLSHA512.Process(SHA512Digest,TRNLTestRSAVectors.Message[1],Length(TRNLTestRSAVectors.Message));

  CheckKey('rsa-1024',1024,TRNLTestRSAVectors.Key1024Modulus,SizeOf(TRNLTestRSAVectors.Key1024Modulus),
           TRNLTestRSAVectors.Key1024Exponent,
           TRNLTestRSAVectors.Key1024PKCS1SHA256,TRNLTestRSAVectors.Key1024PKCS1SHA384,TRNLTestRSAVectors.Key1024PKCS1SHA512,
           TRNLTestRSAVectors.Key1024PSSSHA256,TRNLTestRSAVectors.Key1024PSSSHA384,nil);
  CheckKey('rsa-2048',2048,TRNLTestRSAVectors.Key2048Modulus,SizeOf(TRNLTestRSAVectors.Key2048Modulus),
           TRNLTestRSAVectors.Key2048Exponent,
           TRNLTestRSAVectors.Key2048PKCS1SHA256,TRNLTestRSAVectors.Key2048PKCS1SHA384,TRNLTestRSAVectors.Key2048PKCS1SHA512,
           TRNLTestRSAVectors.Key2048PSSSHA256,TRNLTestRSAVectors.Key2048PSSSHA384,@TRNLTestRSAVectors.Key2048PSSSHA512);
  CheckKey('rsa-2049',2049,TRNLTestRSAVectors.Key2049Modulus,SizeOf(TRNLTestRSAVectors.Key2049Modulus),
           TRNLTestRSAVectors.Key2049Exponent,
           TRNLTestRSAVectors.Key2049PKCS1SHA256,TRNLTestRSAVectors.Key2049PKCS1SHA384,TRNLTestRSAVectors.Key2049PKCS1SHA512,
           TRNLTestRSAVectors.Key2049PSSSHA256,TRNLTestRSAVectors.Key2049PSSSHA384,@TRNLTestRSAVectors.Key2049PSSSHA512);
  CheckKey('rsa-2048 with e = 3',2048,TRNLTestRSAVectors.Key2048E3Modulus,SizeOf(TRNLTestRSAVectors.Key2048E3Modulus),
           TRNLTestRSAVectors.Key2048E3Exponent,
           TRNLTestRSAVectors.Key2048E3PKCS1SHA256,TRNLTestRSAVectors.Key2048E3PKCS1SHA384,TRNLTestRSAVectors.Key2048E3PKCS1SHA512,
           TRNLTestRSAVectors.Key2048E3PSSSHA256,TRNLTestRSAVectors.Key2048E3PSSSHA384,@TRNLTestRSAVectors.Key2048E3PSSSHA512);
  CheckKey('rsa-4096',4096,TRNLTestRSAVectors.Key4096Modulus,SizeOf(TRNLTestRSAVectors.Key4096Modulus),
           TRNLTestRSAVectors.Key4096Exponent,
           TRNLTestRSAVectors.Key4096PKCS1SHA256,TRNLTestRSAVectors.Key4096PKCS1SHA384,TRNLTestRSAVectors.Key4096PKCS1SHA512,
           TRNLTestRSAVectors.Key4096PSSSHA256,TRNLTestRSAVectors.Key4096PSSSHA384,@TRNLTestRSAVectors.Key4096PSSSHA512);
  CheckKey('rsa-8192',8192,TRNLTestRSAVectors.Key8192Modulus,SizeOf(TRNLTestRSAVectors.Key8192Modulus),
           TRNLTestRSAVectors.Key8192Exponent,
           TRNLTestRSAVectors.Key8192PKCS1SHA256,TRNLTestRSAVectors.Key8192PKCS1SHA384,TRNLTestRSAVectors.Key8192PKCS1SHA512,
           TRNLTestRSAVectors.Key8192PSSSHA256,TRNLTestRSAVectors.Key8192PSSSHA384,@TRNLTestRSAVectors.Key8192PSSSHA512);

  CheckCrafted;
  CheckCertificateDigests;

 finally
  FreeAndNil(Instance);
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// A real RSA chain, and where its path ends
// ---------------------------------------------------------------------------------------

// The chain huggingface.co presents, captured by src/tools/capturechain.c: the leaf, Amazon RSA 2048
// M01, and Amazon Root CA 1 cross signed by Starfield Services Root G2 - RSA throughout, and a root at
// the end which is not the self signed one a store has. Held against the moment of the capture, so
// that it keeps working after the leaf runs out.
procedure TestRealRSAChainEndsAtTheFirstTrustAnchor;
var Watchdog:TRNLTestWatchdog;
    Chain,Roots:TRNLX509.TChainEntries;
    DamagedLeaf:array[0..SizeOf(TRNLTestRealChains.Chain0)-1] of TRNLUInt8;
    Leaf,Intermediate,AmazonRoot:TRNLX509Certificate;
    Verdict:TRNLX509Verdict;

 function VerdictName(const aVerdict:TRNLX509Verdict):TRNLRawByteString;
 begin
  result:=TRNLRawByteString(GetEnumName(TypeInfo(TRNLX509Verdict),Ord(aVerdict)));
 end;

 procedure SetRoots(const aCount:TRNLSizeInt;const aFirst,aSecond:PRNLUInt8Array;
                    const aFirstSize,aSecondSize:TRNLSizeInt);
 begin
  FillChar(Roots,SizeOf(Roots),#0);
  if aCount>0 then begin
   Roots[0].Data:=aFirst;
   Roots[0].Size:=aFirstSize;
  end;
  if aCount>1 then begin
   Roots[1].Data:=aSecond;
   Roots[1].Size:=aSecondSize;
  end;
 end;

 function Verify(const aCountRoots:TRNLSizeInt;const aHostName:TRNLRawByteString;
                 const aNow:TRNLInt64):TRNLX509Verdict;
 var Found:TRNLX509Certificate;
 begin
  result:=TRNLX509.VerifyChain(Chain,TRNLTestRealChains.CountChain,Roots,aCountRoots,aHostName,aNow,Found);
 end;

begin

 TestBegin('a real rsa chain verifies, and its path ends at the first trust anchor');
 Watchdog:=TRNLTestWatchdog.Create('real rsa chain',60000);
 try

  FillChar(Chain,SizeOf(Chain),#0);
  Chain[0].Data:=@TRNLTestRealChains.Chain0;
  Chain[0].Size:=SizeOf(TRNLTestRealChains.Chain0);
  Chain[1].Data:=@TRNLTestRealChains.Chain1;
  Chain[1].Size:=SizeOf(TRNLTestRealChains.Chain1);
  Chain[2].Data:=@TRNLTestRealChains.Chain2;
  Chain[2].Size:=SizeOf(TRNLTestRealChains.Chain2);

  // Link by link first, so that a failure below says which signature it was
  Check(Leaf.Parse(TRNLTestRealChains.Chain0,SizeOf(TRNLTestRealChains.Chain0)) and
        Intermediate.Parse(TRNLTestRealChains.Chain1,SizeOf(TRNLTestRealChains.Chain1)) and
        AmazonRoot.Parse(TRNLTestRealChains.Root0,SizeOf(TRNLTestRealChains.Root0)) and
        Leaf.HasRSAPublicKey and Intermediate.HasRSAPublicKey and AmazonRoot.HasRSAPublicKey,
        'the leaf, the intermediate and the root all have to parse, with RSA keys');
  Check(TRNLX509.VerifySignature(Leaf,Intermediate) and TRNLX509.VerifySignature(Intermediate,AmazonRoot),
        'the leaf has to be signed by Amazon RSA 2048 M01, and that by Amazon Root CA 1, both with '+
        'sha256WithRSAEncryption over 2048 bit keys');
  Check((not TRNLX509.VerifySignature(Leaf,AmazonRoot)) and (not TRNLX509.VerifySignature(Intermediate,Leaf)),
        'and neither signature verifies under the wrong key');

  // The store holds the self signed Amazon Root CA 1, the way every system store does. The chain's
  // third entry is a different certificate for the same name, signed by Starfield, so the path has
  // to end one earlier, at the intermediate, which that root signed.
  SetRoots(1,@TRNLTestRealChains.Root0,nil,SizeOf(TRNLTestRealChains.Root0),0);
  Verdict:=Verify(1,TRNLTestRealChains.HostName,TRNLTestRealChains.CapturedAt);
  CheckEqualsRawByteString(VerdictName(Verdict),VerdictName(RNL_X509_VERDICT_ACCEPTED),
                           'with only the self signed Amazon Root CA 1 trusted, the path has to end '+
                           'at the intermediate rather than demand whoever cross signed the root '+
                           'the server sent along');

  // Trusting only Starfield, the path has to go all the way up through the cross signed root
  SetRoots(1,@TRNLTestRealChains.Root1,nil,SizeOf(TRNLTestRealChains.Root1),0);
  Verdict:=Verify(1,TRNLTestRealChains.HostName,TRNLTestRealChains.CapturedAt);
  CheckEqualsRawByteString(VerdictName(Verdict),VerdictName(RNL_X509_VERDICT_ACCEPTED),
                           'with only Starfield Services Root G2 trusted, the same chain has to be '+
                           'accepted along the longer path, through the cross signature');

  SetRoots(2,@TRNLTestRealChains.Root0,@TRNLTestRealChains.Root1,
           SizeOf(TRNLTestRealChains.Root0),SizeOf(TRNLTestRealChains.Root1));
  Verdict:=Verify(2,'www.huggingface.co',TRNLTestRealChains.CapturedAt);
  CheckEqualsRawByteString(VerdictName(Verdict),VerdictName(RNL_X509_VERDICT_ACCEPTED),
                           'the wildcard *.huggingface.co has to cover www.huggingface.co');
  Verdict:=Verify(2,'huggingface.co.example',TRNLTestRealChains.CapturedAt);
  CheckEqualsRawByteString(VerdictName(Verdict),VerdictName(RNL_X509_VERDICT_WRONG_HOST_NAME),
                           'and no other name');
  Verdict:=Verify(0,TRNLTestRealChains.HostName,TRNLTestRealChains.CapturedAt);
  CheckEqualsRawByteString(VerdictName(Verdict),VerdictName(RNL_X509_VERDICT_UNTRUSTED_ROOT),
                           'without a trusted root the chain has to be refused as untrusted');
  Verdict:=Verify(2,TRNLTestRealChains.HostName,Leaf.NotAfter+1);
  CheckEqualsRawByteString(VerdictName(Verdict),VerdictName(RNL_X509_VERDICT_EXPIRED),
                           'one second after the leaf runs out it has to be refused as expired');

  // One bit of the leaf's signature, which is the last thing in its encoding
  Move(TRNLTestRealChains.Chain0,DamagedLeaf,SizeOf(DamagedLeaf));
  DamagedLeaf[SizeOf(DamagedLeaf)-1]:=DamagedLeaf[SizeOf(DamagedLeaf)-1] xor 1;
  Chain[0].Data:=@DamagedLeaf;
  Verdict:=Verify(2,TRNLTestRealChains.HostName,TRNLTestRealChains.CapturedAt);
  CheckEqualsRawByteString(VerdictName(Verdict),VerdictName(RNL_X509_VERDICT_BAD_SIGNATURE),
                           'and a leaf with one bit of its signature turned over has to be refused '+
                           'for its signature');

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// The operating system's roots
// ---------------------------------------------------------------------------------------

// What the system trusts, read the way the platform keeps it - a bundle file on Linux, crypt32's ROOT
// store on Windows, which under wine is filled from the same bundle - and held against the real chain
// of huggingface.co. Not hermetic in the way the rest of the suite is: it reads what this machine has
// installed. That is the point of it, since a store which loads nothing anchors nothing.
procedure TestSystemTrustStoreAnchorsARealChain;
var Watchdog:TRNLTestWatchdog;
    Store:TRNLX509TrustStore;
    Verification:TRNLDTLSVerification;
    Chain:TRNLX509.TChainEntries;
    Leaf:TRNLX509Certificate;
    Added:TRNLSizeInt;
begin

 TestBegin('the system trust store loads and anchors a real chain');
 Watchdog:=TRNLTestWatchdog.Create('system roots',60000);
 Store:=TRNLX509TrustStore.Create;
 try

  Added:=Store.AddSystemRoots;
  Info(TRNLRawByteString(IntToStr(Added))+' root certificate(s) taken from the system store');
  if Check(Added>0,'the system store has to give some roots, or nothing on this machine could ever be '+
                   'verified') then begin

   FillChar(Chain,SizeOf(Chain),#0);
   Chain[0].Data:=@TRNLTestRealChains.Chain0;
   Chain[0].Size:=SizeOf(TRNLTestRealChains.Chain0);
   Chain[1].Data:=@TRNLTestRealChains.Chain1;
   Chain[1].Size:=SizeOf(TRNLTestRealChains.Chain1);
   Chain[2].Data:=@TRNLTestRealChains.Chain2;
   Chain[2].Size:=SizeOf(TRNLTestRealChains.Chain2);

   Verification.InitializeChain(TRNLTestRealChains.HostName,Store,TRNLTestRealChains.CapturedAt);
   Check(Verification.VerifyLeaf(Chain,TRNLTestRealChains.CountChain,Leaf)=RNL_X509_VERDICT_ACCEPTED,
         'and the chain of huggingface.co has to be anchored by them, as every browser anchors it');

   // The same verification without the store has nothing to anchor to
   Verification.TrustStore:=nil;
   Check(Verification.VerifyLeaf(Chain,TRNLTestRealChains.CountChain,Leaf)=RNL_X509_VERDICT_UNTRUSTED_ROOT,
         'while without the store the same chain has to be untrusted');

  end;

 finally
  FreeAndNil(Store);
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// The HTTP/1.1 client, against a server on the loopback interface
// ---------------------------------------------------------------------------------------

type TRNLTestHTTPProgress=class
      public
       Calls:TRNLSizeInt;
       CancelAfter:TRNLSizeInt;
       procedure OnProgress(const aSender:TObject;const aReceived,aTotal:TRNLInt64;var aCancel:boolean);
     end;

procedure TRNLTestHTTPProgress.OnProgress(const aSender:TObject;const aReceived,aTotal:TRNLInt64;var aCancel:boolean);
begin
 inc(Calls);
 if (CancelAfter>0) and (Calls>=CancelAfter) then begin
  aCancel:=true;
 end;
end;

function HTTPResultName(const aResult:TRNLHTTPResult):TRNLRawByteString;
begin
 result:=TRNLRawByteString(GetEnumName(TypeInfo(TRNLHTTPResult),Ord(aResult)));
end;

// Every path of TRNLHTTPClient which a download takes, against RNLTestHTTPServer on 127.0.0.1: keep-
// alive, chunked and close-delimited bodies, redirects relative and across hosts, 303 and 307, a loop
// of redirects, a body of a megabyte and its SHA-256, a resumed download, a server which stalls, a
// progress callback which cancels, Authorization kept within a host and dropped across, and https
// through the TLS stub with the test chain - and refused without it.
procedure TestHTTPClientAgainstALoopbackServer;
var Watchdog:TRNLTestWatchdog;
    Server:TRNLTestHTTPServer;
    Client:TRNLHTTPClient;
    Store:TRNLX509TrustStore;
    Progress:TRNLTestHTTPProgress;
    Response:TRNLHTTPResponse;
    Output:TMemoryStream;
    Body:TStringStream;
    Base,Text,FileName:TRNLRawByteString;
    FileStream:TFileStream;
    Expected:TRNLSHA256Hash;
    Ok:boolean;
 function Fetch(const aMethod,aPath,aHeaders:TRNLRawByteString;const aBody:TStream):TRNLRawByteString;
 begin
  Output.Clear;
  Ok:=Client.Request(aMethod,Base+aPath,aHeaders,aBody,Output,Response);
  SetLength(result,Output.Size);
  if Output.Size>0 then begin
   Move(Output.Memory^,result[1],Output.Size);
  end;
 end;
begin

 TestBegin('the http client takes every path a download takes against a loopback server');
 Watchdog:=TRNLTestWatchdog.Create('http client',120000);
 Server:=TRNLTestHTTPServer.Create;
 Client:=TRNLHTTPClient.Create;
 Store:=TRNLX509TrustStore.Create;
 Progress:=TRNLTestHTTPProgress.Create;
 Output:=TMemoryStream.Create;
 try

  if not Check((Server.Port<>0) and (Server.SecurePort<>0),'the loopback server has to be listening') then begin
   exit;
  end;
  Base:='http://127.0.0.1:'+TRNLRawByteString(IntToStr(Server.Port));
  Client.Timeout:=5000;

  Text:=Fetch('GET','/plain','',nil);
  Check(Ok and (Response.StatusCode=200) and (Text='Hello, world!') and (Response.ContentLength=13),
        'a plain GET has to bring back its body and status');
  Text:=Fetch('GET','/plain','',nil);
  Check(Ok and (Text='Hello, world!') and (Client.CountConnectionsOpened=1) and (Server.CountAccepted=1),
        'and a second one has to go over the same connection, kept alive');

  Text:=Fetch('GET','/chunked','',nil);
  Check(Ok and (Text='chunked hello') and (Client.CountConnectionsOpened=1),
        'a chunked body has to come out whole, still on the same connection');

  Text:=Fetch('GET','/close','',nil);
  Check(Ok and (Text='until the connection ends'),'a body which ends with the connection has to come out whole');
  Fetch('GET','/plain','',nil);
  Check(Ok and (Client.CountConnectionsOpened=2),'and the next request has to open a new connection');

  Text:=Fetch('GET','/redirect/3','',nil);
  Check(Ok and (Text='redirected') and (Response.CountRedirects=3) and
        (Response.FinalURL=Base+'/redirect/0'),
        'three redirects have to be followed, and only the last body kept');
  Text:=Fetch('GET','/dir/relative','',nil);
  Check(Ok and (Text='Hello, world!') and (Response.FinalURL=Base+'/plain'),
        'a relative Location has to be resolved against the URL it came from');

  Body:=TStringStream.Create('the body');
  try
   Text:=Fetch('POST','/see-other','',Body);
   Check(Ok and (Text='GET:'),'a 303 has to turn a POST into a GET without its body');
   Text:=Fetch('POST','/temporary','',Body);
   Check(Ok and (Text='POST:the body'),'a 307 has to keep the POST and send its body again');
  finally
   FreeAndNil(Body);
  end;

  Client.MaximumRedirects:=5;
  Fetch('GET','/loop','',nil);
  CheckEqualsRawByteString(HTTPResultName(Response.Result_),HTTPResultName(RNL_HTTP_RESULT_TOO_MANY_REDIRECTS),
                           'a redirect to itself has to end after the limit');
  Client.MaximumRedirects:=10;

  Text:=Fetch('GET','/big','',nil);
  TRNLSHA256.Process(Expected,TRNLTestHTTPServer.BigBody[1],RNL_TEST_HTTP_BIG_SIZE);
  Check(Ok and (Text=TRNLTestHTTPServer.BigBody) and (Response.BodySize=RNL_TEST_HTTP_BIG_SIZE) and
        TRNLMemory.SecureIsEqual(Response.BodySHA256,Expected,SizeOf(Expected)),
        'a megabyte has to arrive whole, with the SHA-256 of what arrived');

  // A download broken off after 300000 bytes, continued with Range
  FileName:=TRNLRawByteString(IncludeTrailingPathDelimiter({$ifdef fpc}GetTempDir(false){$else}TPath.GetTempPath{$endif})+
                              'rnl-http-test-'+IntToStr(Server.Port)+'.bin');
  FileStream:=TFileStream.Create(String(FileName),fmCreate);
  try
   FileStream.WriteBuffer(TRNLTestHTTPServer.BigBody[1],300000);
  finally
   FreeAndNil(FileStream);
  end;
  try
   Ok:=Client.Download(Base+'/range',String(FileName),Response,true);
   Text:='';
   FileStream:=TFileStream.Create(String(FileName),fmOpenRead or fmShareDenyNone);
   try
    SetLength(Text,FileStream.Size);
    if FileStream.Size>0 then begin
     FileStream.ReadBuffer(Text[1],FileStream.Size);
    end;
   finally
    FreeAndNil(FileStream);
   end;
   Check(Ok and (Response.StatusCode=206) and (Text=TRNLTestHTTPServer.BigBody) and
         (Response.BodySize=RNL_TEST_HTTP_BIG_SIZE) and
         TRNLMemory.SecureIsEqual(Response.BodySHA256,Expected,SizeOf(Expected)),
         'a resumed download has to continue where the file ended, with the SHA-256 of the whole file');
   Ok:=Client.Download(Base+'/range',String(FileName),Response,true);
   Check(Ok and (Response.StatusCode=416) and (Response.BodySize=RNL_TEST_HTTP_BIG_SIZE) and
         TRNLMemory.SecureIsEqual(Response.BodySHA256,Expected,SizeOf(Expected)),
         'and resuming a complete file has to say so, with the hash of what is there');
   // A server which ignores Range sends the whole file, which has to replace the part, not follow it
   FileStream:=TFileStream.Create(String(FileName),fmCreate);
   try
    FileStream.WriteBuffer(TRNLTestHTTPServer.BigBody[1],300000);
   finally
    FreeAndNil(FileStream);
   end;
   Ok:=Client.Download(Base+'/big',String(FileName),Response,true);
   FileStream:=TFileStream.Create(String(FileName),fmOpenRead or fmShareDenyNone);
   try
    Check(Ok and (Response.StatusCode=200) and (FileStream.Size=RNL_TEST_HTTP_BIG_SIZE) and
          TRNLMemory.SecureIsEqual(Response.BodySHA256,Expected,SizeOf(Expected)),
          'a server which ignores the range has to have its whole file replace the part');
   finally
    FreeAndNil(FileStream);
   end;
   Ok:=Client.Download(Base+'/range-wrong',String(FileName)+'.part',Response,false);
   DeleteFile(String(FileName)+'.part');
   FileStream:=TFileStream.Create(String(FileName),fmCreate);
   try
    FileStream.WriteBuffer(TRNLTestHTTPServer.BigBody[1],300000);
   finally
    FreeAndNil(FileStream);
   end;
   Ok:=Client.Download(Base+'/range-wrong',String(FileName),Response,true);
   CheckEqualsRawByteString(HTTPResultName(Response.Result_),HTTPResultName(RNL_HTTP_RESULT_RANGE_MISMATCH),
                            'and one which answers with another range than was asked for has to be refused');
  finally
   DeleteFile(String(FileName));
  end;

  // The server drops a connection the client keeps for reuse; the next request finds it closed and has
  // to try once more on a fresh one
  Fetch('GET','/then-drop','',nil);
  Text:=Fetch('GET','/plain','',nil);
  Check(Ok and (Text='Hello, world!'),
        'a request on a kept connection which the server has closed in the meantime has to succeed on a '+
        'fresh one');

  Client.Timeout:=300;
  Fetch('GET','/stall','',nil);
  CheckEqualsRawByteString(HTTPResultName(Response.Result_),HTTPResultName(RNL_HTTP_RESULT_TIMEOUT),
                           'a server which stalls in the middle of a body has to run into the timeout');
  Client.Timeout:=5000;

  Progress.CancelAfter:=2;
  Client.OnProgress:=Progress.OnProgress;
  Fetch('GET','/big','',nil);
  Client.OnProgress:=nil;
  CheckEqualsRawByteString(HTTPResultName(Response.Result_),HTTPResultName(RNL_HTTP_RESULT_CANCELLED),
                           'a progress callback which says cancel has to end the request');

  // other.test is the same server under another name
  Client.MapHost('other.test','127.0.0.1');
  Fetch('GET','/to-same','Authorization: Bearer secret'#13#10,nil);
  Check(Ok and (Pos(TRNLRawByteString('Authorization: Bearer secret'),Server.LastHeaders)>0),
        'Authorization has to be kept across a redirect within the same host');
  Fetch('GET','/to-other/x','Authorization: Bearer secret'#13#10,nil);
  Check(Ok and (Response.CountRedirects=1) and (Pos(TRNLRawByteString('Authorization'),Server.LastHeaders)=0),
        'and dropped across a redirect to another host');

  // https through the TLS stub, under the test chain's name
  Client.MapHost(RNL_TEST_CERTIFICATE_HOST_NAME,'127.0.0.1');
  Store.Add(TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root));
  Client.UseTrustStore(Store);
  Output.Clear;
  Ok:=Client.Get('https://'+RNL_TEST_CERTIFICATE_HOST_NAME+':'+TRNLRawByteString(IntToStr(Server.SecurePort))+'/plain',
                 Output,Response);
  Check(Ok and (Response.StatusCode=200) and (Output.Size=13),
        'https has to work through the TLS stub, with the certificate checked against the test root');
  Client.CloseIdleConnection;

  Client.UseTrustStore(nil);
  Store.Clear;
  Client.UseTrustStore(Store);
  Output.Clear;
  Ok:=Client.Get('https://'+RNL_TEST_CERTIFICATE_HOST_NAME+':'+TRNLRawByteString(IntToStr(Server.SecurePort))+'/plain',
                 Output,Response);
  Check((not Ok) and (Response.Result_=RNL_HTTP_RESULT_TLS_FAILED) and
        (Response.TLSFailure=RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE) and
        (Response.CertificateVerdict=RNL_X509_VERDICT_UNTRUSTED_ROOT),
        'and be refused, as an untrusted root, without it');

 finally
  FreeAndNil(Output);
  FreeAndNil(Progress);
  FreeAndNil(Client);
  FreeAndNil(Store);
  FreeAndNil(Server);
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// The certificate chain, on the cases a real one cannot give
// ---------------------------------------------------------------------------------------

// TRNLX509.SelfTest pins the real chain of nc-workhorse.rosseaux.com, which says the arithmetic and
// the encoding agree with what a certificate authority actually issues. What it cannot say is
// anything about the paths a verifier is really judged on, because no authority will issue a
// certificate with a missing CA bit or a signature by the wrong key.
//
// Those come from src/tools/makechainvectors.c, which builds them offline with another library and
// writes RNLTestCertificates.pas. Built elsewhere for the same reason the real certificate is used
// elsewhere: a chain this code produced and then accepted would agree with itself.
procedure TestCertificateChainRejectsEveryBrokenPath;
var Watchdog:TRNLTestWatchdog;
    Roots:TRNLX509.TChainEntries;
    Leaf:TRNLX509Certificate;

 procedure Entry(out aEntry:TRNLX509ChainEntry;const aData;const aSize:TRNLSizeInt);
 begin
  aEntry.Data:=PRNLUInt8Array(TRNLPointer(@aData));
  aEntry.Size:=aSize;
 end;

 function VerdictName(const aVerdict:TRNLX509Verdict):TRNLRawByteString;
 begin
  case aVerdict of
   RNL_X509_VERDICT_ACCEPTED:begin result:='accepted'; end;
   RNL_X509_VERDICT_MALFORMED:begin result:='malformed'; end;
   RNL_X509_VERDICT_EMPTY_CHAIN:begin result:='empty chain'; end;
   RNL_X509_VERDICT_CHAIN_TOO_LONG:begin result:='chain too long'; end;
   RNL_X509_VERDICT_BAD_SIGNATURE:begin result:='bad signature'; end;
   RNL_X509_VERDICT_ISSUER_MISMATCH:begin result:='issuer mismatch'; end;
   RNL_X509_VERDICT_NOT_A_CERTIFICATE_AUTHORITY:begin result:='not a certificate authority'; end;
   RNL_X509_VERDICT_PATH_TOO_LONG:begin result:='path too long'; end;
   RNL_X509_VERDICT_MISSING_KEY_CERT_SIGN:begin result:='missing keyCertSign'; end;
   RNL_X509_VERDICT_EXPIRED:begin result:='expired'; end;
   RNL_X509_VERDICT_NOT_YET_VALID:begin result:='not yet valid'; end;
   RNL_X509_VERDICT_NO_CLOCK:begin result:='no clock'; end;
   RNL_X509_VERDICT_UNTRUSTED_ROOT:begin result:='untrusted root'; end;
   RNL_X509_VERDICT_WRONG_HOST_NAME:begin result:='wrong host name'; end;
   else begin result:='not a server certificate'; end;
  end;
 end;

 // One path, one expected verdict. The verdict and not merely acceptance, because "expired" and
 // "signed by somebody else" are a clock which needs setting and an attack, and a verifier which
 // says the same thing for both is telling the caller nothing.
 procedure Expect(const aWhat:TRNLRawByteString;
                  const aChain:TRNLX509.TChainEntries;const aChainLength:TRNLSizeInt;
                  const aCountRoots:TRNLSizeInt;
                  const aHostName:TRNLRawByteString;
                  const aNow:TRNLInt64;
                  const aWanted:TRNLX509Verdict);
 var Verdict:TRNLX509Verdict;
 begin
  Verdict:=TRNLX509.VerifyChain(aChain,aChainLength,Roots,aCountRoots,aHostName,aNow,Leaf);
  Check(Verdict=aWanted,
        aWhat+' has to come back as "'+VerdictName(aWanted)+'" and came back as "'+
        VerdictName(Verdict)+'"');
 end;

 procedure RunTheCases;
 var Chain:TRNLX509.TChainEntries;
 begin

  Entry(Roots[0],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root));

  Entry(Chain[0],TRNLTestCertificates.Leaf,SizeOf(TRNLTestCertificates.Leaf));
  Entry(Chain[1],TRNLTestCertificates.Intermediate,SizeOf(TRNLTestCertificates.Intermediate));
  Expect('a path which is right in every way',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_ACCEPTED);

  // The same path with the root sent along, which is what a server does when it includes its own
  Entry(Chain[2],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root));
  Expect('the same path with the root included',Chain,3,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_ACCEPTED);

  // And with nothing trusted, which is the whole point of a trust store
  Expect('a path to a root nobody trusts',Chain,2,0,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_UNTRUSTED_ROOT);

  Expect('a path for another host',Chain,2,1,
         'other.test',RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_WRONG_HOST_NAME);

  // Zero is no clock, and a validity period which cannot be checked is not one which is honored
  Expect('a path checked without a clock',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,0,RNL_X509_VERDICT_NO_CLOCK);

  Expect('an empty path',Chain,0,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_EMPTY_CHAIN);

  Entry(Chain[0],TRNLTestCertificates.LeafExpired,SizeOf(TRNLTestCertificates.LeafExpired));
  Expect('a leaf whose window has closed',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_EXPIRED);

  Entry(Chain[0],TRNLTestCertificates.LeafNotYetValid,SizeOf(TRNLTestCertificates.LeafNotYetValid));
  Expect('a leaf whose window has not opened',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_NOT_YET_VALID);

  // The one that matters most: everything about it is in order except who signed it
  Entry(Chain[0],TRNLTestCertificates.LeafSignedByAStranger,
        SizeOf(TRNLTestCertificates.LeafSignedByAStranger));
  Expect('a leaf signed by somebody else entirely',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_BAD_SIGNATURE);

  Entry(Chain[0],TRNLTestCertificates.LeafWithAnotherIssuerName,
        SizeOf(TRNLTestCertificates.LeafWithAnotherIssuerName));
  Expect('a leaf naming an issuer which is not the one above it',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_ISSUER_MISMATCH);

  Entry(Chain[0],TRNLTestCertificates.LeafForClientAuthentication,
        SizeOf(TRNLTestCertificates.LeafForClientAuthentication));
  Expect('a leaf issued for authenticating a client',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,
         RNL_X509_VERDICT_NOT_A_SERVER_CERTIFICATE);

  // Without the CA bit it is a leaf, and a leaf may not have signed anything
  Entry(Chain[0],TRNLTestCertificates.Leaf,SizeOf(TRNLTestCertificates.Leaf));
  Entry(Chain[1],TRNLTestCertificates.IntermediateNotACA,
        SizeOf(TRNLTestCertificates.IntermediateNotACA));
  Expect('an authority without the CA bit',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,
         RNL_X509_VERDICT_NOT_A_CERTIFICATE_AUTHORITY);

  Entry(Chain[1],TRNLTestCertificates.IntermediateWithoutKeyCertSign,
        SizeOf(TRNLTestCertificates.IntermediateWithoutKeyCertSign));
  Expect('an authority whose key usage forbids signing certificates',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,
         RNL_X509_VERDICT_MISSING_KEY_CERT_SIGN);

  // A path length of zero allows no intermediate under it, and here there is one
  Entry(Chain[0],TRNLTestCertificates.LeafUnderSubIntermediate,
        SizeOf(TRNLTestCertificates.LeafUnderSubIntermediate));
  Entry(Chain[1],TRNLTestCertificates.SubIntermediate,
        SizeOf(TRNLTestCertificates.SubIntermediate));
  Entry(Chain[2],TRNLTestCertificates.Intermediate,SizeOf(TRNLTestCertificates.Intermediate));
  Expect('a path one longer than its length constraint allows',Chain,3,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_PATH_TOO_LONG);

  // And the very same path under an authority which allows one more, which is what says the check
  // is a constraint and not simply a ban on depth
  Entry(Chain[2],TRNLTestCertificates.IntermediateAllowingOneMore,
        SizeOf(TRNLTestCertificates.IntermediateAllowingOneMore));
  Expect('the same path under a constraint which allows it',Chain,3,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_ACCEPTED);

  // Something above the path which cannot be read at all. A real server sends exactly this: the
  // chain of nc-workhorse.rosseaux.com ends with ISRG Root X2 cross signed by ISRG Root X1, and
  // that signature is RSA, which this code has no way to check and no reason to - the root above
  // it is trusted on its own account. Refusing the whole path over it, which is what happened
  // before this case existed, means never connecting to that relay at all.
  //
  // A truncated root stands in for it here: what matters is only that it does not parse.
  Entry(Chain[0],TRNLTestCertificates.Leaf,SizeOf(TRNLTestCertificates.Leaf));
  Entry(Chain[1],TRNLTestCertificates.Intermediate,SizeOf(TRNLTestCertificates.Intermediate));
  Entry(Chain[2],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root)-16);
  Expect('a path with something unreadable above it',Chain,3,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_ACCEPTED);

  // And the same rubbish one place lower, where the path really does need it. Ignoring what cannot
  // be read must only ever shorten the path, never bridge a gap in it.
  Entry(Chain[1],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root)-16);
  Entry(Chain[2],TRNLTestCertificates.Intermediate,SizeOf(TRNLTestCertificates.Intermediate));
  Expect('a path with something unreadable in the middle of it',Chain,3,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,
         RNL_X509_VERDICT_UNTRUSTED_ROOT);

  // The leaf itself is never surplus
  Entry(Chain[0],TRNLTestCertificates.Leaf,SizeOf(TRNLTestCertificates.Leaf)-16);
  Entry(Chain[1],TRNLTestCertificates.Intermediate,SizeOf(TRNLTestCertificates.Intermediate));
  Expect('a leaf which cannot be read',Chain,2,1,
         RNL_TEST_CERTIFICATE_HOST_NAME,RNL_TEST_CERTIFICATE_NOW,RNL_X509_VERDICT_MALFORMED);

 end;

begin

 TestBegin('the certificate chain rejects every broken path');
 Watchdog:=TRNLTestWatchdog.Create('certificate chain',60000);
 try
  FillChar(Roots,SizeOf(TRNLX509.TChainEntries),#0);
  RunTheCases;
 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// P-256, past the one vector
// ---------------------------------------------------------------------------------------

// TRNLP256.SelfTest pins one NIST CAVP vector, which says the arithmetic agrees with the standard
// for one private key and one counter side point. Three things it cannot say:
//
// Whether agreement is symmetric. The vector fixes one side of the exchange; an error which treated
// the two sides differently would still reproduce it.
//
// Whether a generated key is any good. The vector brings its own private key, so key generation is
// never exercised by it at all - and a generator which returned zero, or something at or above the
// group order, would pass it.
//
// What happens to the scalars at the edges. Zero and the group order itself are the two which have
// to be refused, and no vector contains them because no vector is allowed to.
procedure TestP256AgreementIsSymmetricAndRefusesTheEdges;
const COUNT_ROUNDS=4;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;

 // Both sides of a fresh exchange have to arrive at the same secret
 procedure CheckAgreementIsSymmetric;
 var Round_:TRNLSizeInt;
     PrivateA,PrivateB:array[0..TRNLP256.ElementSize-1] of TRNLUInt8;
     PublicA,PublicB:array[0..TRNLP256.PointSize-1] of TRNLUInt8;
     SecretA,SecretB:array[0..TRNLP256.ElementSize-1] of TRNLUInt8;
     Point_:TRNLECPoint;
     AllAgreed,AllValid,AllDiffered:boolean;
     Previous:array[0..TRNLP256.ElementSize-1] of TRNLUInt8;
 begin

  AllAgreed:=true;
  AllValid:=true;
  AllDiffered:=true;
  FillChar(Previous,SizeOf(Previous),#0);

  for Round_:=1 to COUNT_ROUNDS do begin

   TRNLP256.GenerateKeyPair(RandomGenerator,PrivateA,PublicA);
   TRNLP256.GenerateKeyPair(RandomGenerator,PrivateB,PublicB);

   // A generated public key has to be a point this very code would accept from a stranger
   if not (TRNLP256.DecodePoint(Point_,PublicA,SizeOf(PublicA)) and
           TRNLP256.DecodePoint(Point_,PublicB,SizeOf(PublicB))) then begin
    AllValid:=false;
   end;

   if not (TRNLP256.SharedSecret(SecretA,PrivateA,PublicB,SizeOf(PublicB)) and
           TRNLP256.SharedSecret(SecretB,PrivateB,PublicA,SizeOf(PublicA)) and
           TRNLMemory.SecureIsEqual(SecretA,SecretB,SizeOf(SecretA))) then begin
    AllAgreed:=false;
   end;

   // And a fresh pair every round, so that a generator which had got stuck would show
   if (Round_>1) and TRNLMemory.SecureIsEqual(SecretA,Previous,SizeOf(SecretA)) then begin
    AllDiffered:=false;
   end;
   Move(SecretA,Previous,SizeOf(Previous));

  end;

  Check(AllValid,'a generated public key has to be a point which decodes and sits on the curve');
  Check(AllAgreed,'and both sides of a fresh exchange have to arrive at the same secret, which the '+
                  'one published vector cannot say because it only fixes one side of one exchange');
  Check(AllDiffered,'and a new exchange has to give a new secret, so that a generator which stopped '+
                    'producing anything would not go unnoticed');

 end;

 // The two scalars which are not private keys
 procedure CheckTheScalarEdgesAreRefused;
 const ZERO_KEY:array[0..31] of TRNLUInt8=
        (
         $00,$00,$00,$00,$00,$00,$00,$00,$00,$00,$00,$00,
         $00,$00,$00,$00,$00,$00,$00,$00,$00,$00,$00,$00,
         $00,$00,$00,$00,$00,$00,$00,$00
        );
       // n itself, which is congruent to zero and would multiply any point to infinity
       ORDER_KEY:array[0..31] of TRNLUInt8=
        (
         $ff,$ff,$ff,$ff,$00,$00,$00,$00,$ff,$ff,$ff,$ff,
         $ff,$ff,$ff,$ff,$bc,$e6,$fa,$ad,$a7,$17,$9e,$84,
         $f3,$b9,$ca,$c2,$fc,$63,$25,$51
        );
 var PrivateKey:array[0..TRNLP256.ElementSize-1] of TRNLUInt8;
     PublicKey:array[0..TRNLP256.PointSize-1] of TRNLUInt8;
     Secret:array[0..TRNLP256.ElementSize-1] of TRNLUInt8;
     Damaged:array[0..TRNLP256.PointSize-1] of TRNLUInt8;
 begin

  TRNLP256.GenerateKeyPair(RandomGenerator,PrivateKey,PublicKey);

  Check(not TRNLP256.SharedSecret(Secret,ZERO_KEY,PublicKey,SizeOf(PublicKey)),
        'a private key of zero has to be refused, since it would agree on the point at infinity '+
        'with anybody at all');

  Check(not TRNLP256.SharedSecret(Secret,ORDER_KEY,PublicKey,SizeOf(PublicKey)),
        'and so does the group order itself, which is congruent to zero and would do the same');

  // The encoding around the point, which is the other thing a stranger writes
  Move(PublicKey,Damaged,SizeOf(PublicKey));
  Damaged[0]:=$02;
  Check(not TRNLP256.SharedSecret(Secret,PrivateKey,Damaged,SizeOf(Damaged)),
        'a compressed point is refused rather than half read, since unpacking one needs a square '+
        'root this code does not have');

  Check(not TRNLP256.SharedSecret(Secret,PrivateKey,PublicKey,SizeOf(PublicKey)-1),
        'and so is a point one byte short of the length its own format fixes');

 end;

begin

 TestBegin('p-256 agreement is symmetric and refuses the scalars at its edges');
 Watchdog:=TRNLTestWatchdog.Create('p-256',60000);
 try

  RandomGenerator:=TRNLRandomGenerator.Create;
  try
   CheckAgreementIsSymmetric;
   CheckTheScalarEdgesAreRefused;
  finally
   FreeAndNil(RandomGenerator);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// A wrong password has to say so
// ---------------------------------------------------------------------------------------

// Found by the first contact with a real coturn, which is what iceplan.md said was still missing
// from the chain. Pointed at nc-workhorse.rosseaux.com with credentials that were nonsense on
// purpose, the allocation failed and LastFailedAllocationErrorCode read zero - which is what it
// reads when nothing was ever answered at all.
//
// What happened: Establish sends bare, is told 401 with realm and nonce, signs, is told 401 again
// because the password is wrong, takes the fresh nonce, signs again, and so on until its four
// attempts run out - and then falls out of the loop without ever setting the code. So the one
// property whose whole job is to say why an allocation failed said nothing, in the commonest way
// for one to fail.
//
// Two things were wrong and both are fixed. A 401 answering a request which already carried
// credentials is final, per RFC 8489 section 9.2.4, rather than something to try again with the
// same password. And running out of attempts sets the code of the last rejection, so that giving
// up cannot be mistaken for silence.
procedure TestTURNAllocationSaysWhyItWasRefused;
const TURN_HOST='203.0.113.9';
      TURN_PORT=3482;
      RELAYED_HOST='198.51.100.30';
      TURN_USERNAME='rnl-test-user';
      TURN_PASSWORD='rnl-test-password';
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    TURNServer:TRNLTestTURNServer;
    TURNNetwork:TRNLTURNNetwork;
    TURNAddress:TRNLAddress;
    RelayedHost:TRNLHostAddress;
    Socket:TRNLSocket;
    Established:boolean;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  VirtualNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

begin

 TestBegin('a refused turn allocation says which rejection it was');
 Watchdog:=TRNLTestWatchdog.Create('turn allocation error code',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    TURNAddress:=AddressOf(TURN_HOST,TURN_PORT);
    RelayedHost:=AddressOf(RELAYED_HOST,0).Host;

    TURNServer:=TRNLTestTURNServer.Create(Instance,VirtualNetwork,TURN_PORT,
                                          RNL_TEST_TURN_SERVER_CORRECT,
                                          TURNAddress.Host,RelayedHost,
                                          TURN_USERNAME,TURN_PASSWORD);
    try

     // The right user, the wrong password, which is the shape of the mistake a deployment actually
     // makes. The server is the correct one: what is under test is the client's reaction, not any
     // misbehavior of the server.
     TURNNetwork:=TRNLTURNNetwork.Create(Instance,VirtualNetwork,TURNAddress,
                                         TURN_USERNAME,'not-the-password');
     try
      Socket:=TURNNetwork.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
      if not Check(Socket<>RNL_SOCKET_NULL,'a socket has to come up') then begin
       exit;
      end;
      try

       Established:=TURNNetwork.SocketBind(Socket,nil,RNL_IPV4);

       Check(TURNNetwork.TotalAllocations=0,
             'a wrong password must not get an allocation');

       CheckEqualsInt64(TRNLInt64(TURNNetwork.LastFailedAllocationErrorCode),401,
                        'and the refusal has to be reported as the 401 it was, rather than as the '+
                        'zero which means nothing ever answered');

       // The client of a relay which will not have it still has to come out with a working socket,
       // the same as when an allocation is refused outright
       Check(Established,'the socket stays usable without the relay, as it does for any other '+
                         'refused allocation');

       Info('the server said 401 '+TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_UNAUTHORIZED)))+
            ' time(s)');

       // Twice and no more: once for the bare request, which is how the realm and the nonce are
       // asked for, and once for the signed one. A third would mean the client kept trying with a
       // password it had already been told was wrong.
       CheckEqualsInt64(TRNLInt64(TURNServer.Count(RNL_TEST_TURN_COUNT_UNAUTHORIZED)),2,
                        'and the client has to stop after being told once that the credentials it '+
                        'sent are wrong, instead of asking again with the same ones');

      finally
       TURNNetwork.SocketDestroy(Socket);
      end;
     finally
      FreeAndNil(TURNNetwork);
     end;

    finally
     FreeAndNil(TURNServer);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// The DTLS record layer, where a parser meets a datagram from a stranger
// ---------------------------------------------------------------------------------------

// TRNLDTLSRecord.SelfTest pins one whole record against a separate implementation, which says the
// wire format is right. What it cannot say is anything about the records which are wrong, and those
// are the ones that matter: Unprotect reads a length field, a header flag and a sequence number out
// of a datagram which anybody on the path may have written.
//
// Driven straight through the record layer with no host and no network, because what is under test
// is arithmetic over a buffer and observing it through two hosts would take seconds and could be
// blamed on half a dozen other things.
procedure TestDTLSRecordLayerRejectsWhatDoesNotAddUp;
const EPOCH=2;
      SEQUENCE_NUMBER=$1234;
var Watchdog:TRNLTestWatchdog;
    Secret:array[0..31] of TRNLUInt8;
    Keys:TRNLDTLSTrafficKeys;
    Content:array[0..19] of TRNLUInt8;
    Index:TRNLSizeInt;

 // Whatever came out of Protect, run through Unprotect on a fresh window
 function Accepts(const aDatagram;const aDatagramSize:TRNLSizeUInt):boolean;
 var Window:TRNLDTLSReplayWindow;
     Recovered:array[0..255] of TRNLUInt8;
     RecoveredSize,ConsumedSize:TRNLSizeUInt;
     ContentType:TRNLUInt8;
     SequenceNumber:TRNLUInt64;
 begin
  Window.Initialize;
  result:=TRNLDTLSRecord.Unprotect(Recovered,RecoveredSize,ContentType,SequenceNumber,ConsumedSize,
                                   SizeOf(Recovered),Keys,EPOCH,Window,aDatagram,aDatagramSize);
 end;

 // Every one of these is a header a stranger can write, and every one of them has to come back false
 // rather than as a read past the end of the buffer
 procedure CheckMalformedRecordsAreRefused;
 var Datagram,Damaged:array[0..127] of TRNLUInt8;
     DatagramSize:TRNLSizeUInt;
     AllRefused:boolean;

  procedure Refuse(const aWhat:TRNLRawByteString;const aSize:TRNLSizeUInt);
  begin
   if Accepts(Damaged,aSize) then begin
    AllRefused:=false;
    Info('accepted a record with '+aWhat);
   end;
  end;

 begin

  if not TRNLDTLSRecord.Protect(Datagram,DatagramSize,SizeOf(Datagram),Keys,
                                EPOCH,SEQUENCE_NUMBER,
                                TRNLDTLSRecord.CONTENT_TYPE_HANDSHAKE,
                                Content,SizeOf(Content)) then begin
   Check(false,'the record layer has to be able to protect a record at all');
   exit;
  end;

  Check(Accepts(Datagram,DatagramSize),
        'the record which was just built has to be accepted, or nothing below means anything');

  AllRefused:=true;

  Move(Datagram,Damaged,DatagramSize);
  Refuse('nothing in it at all',0);

  Move(Datagram,Damaged,DatagramSize);
  Refuse('a header cut off after four bytes',4);

  // The top three bits say DTLSCiphertext. Anything else is a record this client cannot lay out.
  Move(Datagram,Damaged,DatagramSize);
  Damaged[0]:=Damaged[0] and not TRNLUInt8($e0);
  Refuse('the fixed bits of the unified header cleared',DatagramSize);

  // No connection id was ever negotiated, so the header length cannot be computed and guessing at
  // it is how a parser walks off the end
  Move(Datagram,Damaged,DatagramSize);
  Damaged[0]:=Damaged[0] or TRNLUInt8($10);
  Refuse('a connection id nobody negotiated',DatagramSize);

  Move(Datagram,Damaged,DatagramSize);
  Damaged[0]:=(Damaged[0] and not TRNLUInt8($03)) or TRNLUInt8((EPOCH+1) and $03);
  Refuse('an epoch which is not the one being read',DatagramSize);

  // The length field is the one which must not be believed. Two of them: one just past the end,
  // which is the case the bounds check exists for, and one absurd. Only the first really tests it -
  // an absurd length is caught a second time by the size of the plaintext buffer, so a missing
  // bounds check would still look handled.
  Move(Datagram,Damaged,DatagramSize);
  TRNLMemoryAccess.StoreBigEndianUInt16(Damaged[3],
                                        TRNLUInt16((DatagramSize-TRNLDTLSRecord.SentHeaderSize)+1));
  Refuse('a length one byte past the end of the datagram',DatagramSize);

  Move(Datagram,Damaged,DatagramSize);
  Damaged[3]:=$7f;
  Damaged[4]:=$ff;
  Refuse('a length far larger than the datagram',DatagramSize);

  Move(Datagram,Damaged,DatagramSize);
  Damaged[3]:=0;
  Damaged[4]:=0;
  Refuse('a length of zero, which leaves no room for a tag',DatagramSize);

  // Under sixteen bytes of ciphertext there is nothing to take the sequence number mask from
  Move(Datagram,Damaged,DatagramSize);
  Damaged[3]:=0;
  Damaged[4]:=15;
  Refuse('fifteen bytes of ciphertext, one short of a mask',TRNLSizeUInt(TRNLDTLSRecord.SentHeaderSize)+15);

  // What this says, exactly: none of these is accepted. What refuses most of them is the tag rather
  // than the check written above it, because the header is the associated data and so every one of
  // these rewrites breaks the AEAD anyway - removing the connection id test, the fixed bits test or
  // the epoch test leaves this check green.
  //
  // Those tests are therefore not about the verdict but about which bytes are read on the way to it,
  // and a behavioral test cannot see that. It was checked separately instead, by laying a record so
  // that it ends exactly at the border of an unreadable page: with the length bounds check the
  // record is refused without touching the page, and without it the read faults. That probe is not
  // in this suite because it needs mmap and would not build on Windows.
  Check(AllRefused,'no malformed record may be accepted, whichever of the two says no');

 end;

 // A datagram may carry several records, which is what the length field is for
 procedure CheckTwoRecordsInOneDatagram;
 var Datagram:array[0..255] of TRNLUInt8;
     Recovered:array[0..255] of TRNLUInt8;
     Window:TRNLDTLSReplayWindow;
     FirstSize,SecondSize,RecoveredSize,ConsumedSize,Offset:TRNLSizeUInt;
     ContentType:TRNLUInt8;
     SequenceNumber:TRNLUInt64;
     Both:boolean;
 begin

  if not (TRNLDTLSRecord.Protect(Datagram[0],FirstSize,SizeOf(Datagram),Keys,
                                 EPOCH,SEQUENCE_NUMBER,
                                 TRNLDTLSRecord.CONTENT_TYPE_HANDSHAKE,
                                 Content,SizeOf(Content)) and
          TRNLDTLSRecord.Protect(Datagram[FirstSize],SecondSize,
                                 TRNLSizeUInt(SizeOf(Datagram))-FirstSize,Keys,
                                 EPOCH,SEQUENCE_NUMBER+1,
                                 TRNLDTLSRecord.CONTENT_TYPE_ACK,
                                 Content,SizeOf(Content))) then begin
   Check(false,'two records have to fit into one datagram');
   exit;
  end;

  Window.Initialize;
  Both:=true;
  Offset:=0;

  if not (TRNLDTLSRecord.Unprotect(Recovered,RecoveredSize,ContentType,SequenceNumber,ConsumedSize,
                                   SizeOf(Recovered),Keys,EPOCH,Window,
                                   Datagram[Offset],(FirstSize+SecondSize)-Offset) and
          (ContentType=TRNLDTLSRecord.CONTENT_TYPE_HANDSHAKE) and
          (SequenceNumber=SEQUENCE_NUMBER) and
          (ConsumedSize=FirstSize)) then begin
   Both:=false;
  end;
  inc(Offset,ConsumedSize);

  if not (TRNLDTLSRecord.Unprotect(Recovered,RecoveredSize,ContentType,SequenceNumber,ConsumedSize,
                                   SizeOf(Recovered),Keys,EPOCH,Window,
                                   Datagram[Offset],(FirstSize+SecondSize)-Offset) and
          (ContentType=TRNLDTLSRecord.CONTENT_TYPE_ACK) and
          (SequenceNumber=(SEQUENCE_NUMBER+1)) and
          (ConsumedSize=SecondSize)) then begin
   Both:=false;
  end;

  Check(Both,'two records packed into one datagram have to come out one after the other, each with '+
             'its own content type and sequence number, which is what the length field is there for');

 end;

 // The window is what stands between the peer and a record it has already had
 procedure CheckTheReplayWindow;
 const WIDTH=TRNLDTLSReplayWindow.Width;
 var Window:TRNLDTLSReplayWindow;
     Passed:boolean;
 begin

  Window.Initialize;
  Passed:=Window.Permits(100);
  Window.Remember(100);
  Passed:=Passed and not Window.Permits(100);

  // Something older but still inside the window is a reordered record and has to get through once
  Passed:=Passed and Window.Permits(90);
  Window.Remember(90);
  Passed:=Passed and not Window.Permits(90);
  // and 100 must not have been forgotten in the process
  Passed:=Passed and not Window.Permits(100);

  // Older than the window is not a reordering any more, it is a replay which cannot be told apart
  Passed:=Passed and not Window.Permits(100-WIDTH);
  Passed:=Passed and not Window.Permits(0);

  // A jump forward is normal on a lossy path and has to be taken
  Passed:=Passed and Window.Permits(1000);
  Window.Remember(1000);
  Passed:=Passed and not Window.Permits(1000);
  // and everything the jump left behind is now out of reach
  Passed:=Passed and not Window.Permits(100);

  Check(Passed,'the replay window has to take a record once, refuse it the second time, still take '+
               'a reordered one from inside the window, and refuse everything which fell out of it');

 end;

 // The window is moved forward only by records the AEAD has vouched for. If a forged one moved it,
 // anybody able to put a datagram on the path could name a sequence number far ahead and have every
 // genuine record behind it refused as a replay - a denial of service which needs no key at all.
 procedure CheckAForgedRecordDoesNotMoveTheWindow;
 var Datagram,Damaged:array[0..127] of TRNLUInt8;
     Recovered:array[0..127] of TRNLUInt8;
     Window:TRNLDTLSReplayWindow;
     DatagramSize,RecoveredSize,ConsumedSize:TRNLSizeUInt;
     ContentType:TRNLUInt8;
     SequenceNumber:TRNLUInt64;
     Forged,Genuine:boolean;
 begin

  if not TRNLDTLSRecord.Protect(Datagram,DatagramSize,SizeOf(Datagram),Keys,
                                EPOCH,SEQUENCE_NUMBER,
                                TRNLDTLSRecord.CONTENT_TYPE_HANDSHAKE,
                                Content,SizeOf(Content)) then begin
   Check(false,'the record layer has to be able to protect a record at all');
   exit;
  end;

  // The same sequence number, with the ciphertext turned over so that the tag will not verify
  Move(Datagram,Damaged,DatagramSize);
  Damaged[TRNLDTLSRecord.SentHeaderSize]:=Damaged[TRNLDTLSRecord.SentHeaderSize] xor $ff;

  Window.Initialize;
  Forged:=TRNLDTLSRecord.Unprotect(Recovered,RecoveredSize,ContentType,SequenceNumber,ConsumedSize,
                                   SizeOf(Recovered),Keys,EPOCH,Window,Damaged,DatagramSize);
  Genuine:=TRNLDTLSRecord.Unprotect(Recovered,RecoveredSize,ContentType,SequenceNumber,ConsumedSize,
                                    SizeOf(Recovered),Keys,EPOCH,Window,Datagram,DatagramSize);

  Check((not Forged) and Genuine,
        'a record which fails its tag must not be remembered, so that the genuine one carrying the '+
        'same sequence number still gets through afterwards');

 end;

 // Only the low bits travel, so the rest is put back from what has been seen
 procedure CheckSequenceNumberReconstruction;
 var Window:TRNLDTLSReplayWindow;
     Passed:boolean;
 begin

  Window.Initialize;

  // Nothing seen yet, so the number is taken as it stands
  Passed:=Window.Reconstruct($1234,2)=$1234;

  Window.Remember($fffe);
  // The next one after $fffe is $ffff, and $0000 on the wire past it means $10000 rather than zero.
  // Getting this wrong is a connection which dies at every wrap of the low sixteen bits.
  Passed:=Passed and (Window.Reconstruct($ffff,2)=$ffff);
  Passed:=Passed and (Window.Reconstruct($0000,2)=$10000);
  Passed:=Passed and (Window.Reconstruct($0001,2)=$10001);
  // while something a little behind is still a reordered record from this side of the wrap
  Passed:=Passed and (Window.Reconstruct($fff0,2)=$fff0);

  Window.Initialize;
  Window.Remember($20ff);
  // The same with a single byte on the wire, where the wrap comes round 256 times as often
  Passed:=Passed and (Window.Reconstruct($00,1)=$2100);
  Passed:=Passed and (Window.Reconstruct($fe,1)=$20fe);

  Check(Passed,'a sequence number has to be put back as the value closest to the one expected next, '+
               'so that the wrap of the low bits which travel is not read as a jump back to zero');

 end;

begin

 TestBegin('the dtls record layer rejects what does not add up');
 Watchdog:=TRNLTestWatchdog.Create('dtls record layer',60000);
 try

  for Index:=0 to SizeOf(Secret)-1 do begin
   Secret[Index]:=TRNLUInt8((Index*29) xor $5c);
  end;
  for Index:=0 to SizeOf(Content)-1 do begin
   Content[Index]:=TRNLUInt8($40+Index);
  end;

  if not Keys.DeriveFrom(Secret,SizeOf(Secret)) then begin
   Check(false,'the traffic keys have to derive');
  end else begin
   CheckMalformedRecordsAreRefused;
   CheckTwoRecordsInOneDatagram;
   CheckTheReplayWindow;
   CheckAForgedRecordDoesNotMoveTheWindow;
   CheckSequenceNumberReconstruction;
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// The DTLS 1.2 handshake
// ---------------------------------------------------------------------------------------

// The name of a failure, for a message which says what came back rather than only that something
// did. "Timeout" and "bad certificate" are a server which is not there and a server which is
// somebody else, and a test which prints neither is a test nobody can act on.
function DTLSFailureName(const aFailure:TRNLDTLS12ClientFailure):TRNLRawByteString;
begin
 case aFailure of
  RNL_DTLS12_CLIENT_FAILURE_NONE:begin result:='none'; end;
  RNL_DTLS12_CLIENT_FAILURE_TIMEOUT:begin result:='timeout'; end;
  RNL_DTLS12_CLIENT_FAILURE_ALERT:begin result:='alert'; end;
  RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE:begin result:='malformed message'; end;
  RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE:begin result:='unexpected message'; end;
  RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_CURVE:begin result:='unsupported curve'; end;
  RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE:begin result:='bad certificate'; end;
  RNL_DTLS12_CLIENT_FAILURE_BAD_KEY_EXCHANGE_SIGNATURE:begin result:='bad key exchange signature'; end;
  RNL_DTLS12_CLIENT_FAILURE_BAD_FINISHED:begin result:='bad finished'; end;
  else begin result:='internal'; end;
 end;
end;

// The whole DTLS 1.2 handshake, driven against a server stub over a virtual clock.
//
// No socket and no thread on either side: the test moves every datagram by hand and moves the clock
// only when there is nothing left to deliver. That is what makes "the client retransmits its flight
// one second later" a thing which can be asserted at the millisecond rather than waited for, and it
// is why the stub next door is not a TThread like the STUN and TURN ones.
//
// What this does not prove, and must not be read as proving: that any of it is right on the wire.
// Both halves run RNL's own key schedule, record layer and transcript, so a handshake completing
// here says the two agree with each other and nothing more. What says they agree with anybody else
// is the captured vectors in RNL.pas, which came out of a handshake a real coturn accepted.
procedure TestDTLSHandshakeCompletesAgainstEveryHonestServer;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;
    Roots:TRNLX509.TChainEntries;
    Verification:TRNLDTLSVerification;

 procedure Entry(out aEntry:TRNLX509ChainEntry;const aData;const aSize:TRNLSizeInt);
 begin
  aEntry.Data:=PRNLUInt8Array(TRNLPointer(@aData));
  aEntry.Size:=aSize;
 end;

 // The signer the stub runs on, held to RFC 6979 appendix A.2.5 - the same published pair the
 // verifier in RNL.pas is pinned against. Without this every handshake below could rest on a signer
 // which is wrong in exactly the same direction as the verifier, and all of them would still pass.
 procedure CheckTheStubsSignerAgainstItsVector;
 const PrivateKey:array[0..31] of TRNLUInt8=
        (
         $c9,$af,$a9,$d8,$45,$ba,$75,$16,$6b,$5c,$21,$57,
         $67,$b1,$d6,$93,$4e,$50,$c3,$db,$36,$e8,$9b,$12,
         $7b,$8a,$62,$2b,$12,$0f,$67,$21
        );
       // The per signature secret RFC 6979 derives for this key and message
       K:array[0..31] of TRNLUInt8=
        (
         $a6,$e3,$c5,$7d,$d0,$1a,$be,$90,$08,$65,$38,$39,
         $83,$55,$dd,$4c,$3b,$17,$aa,$87,$33,$82,$b0,$f2,
         $4d,$61,$29,$49,$3d,$8a,$ad,$60
        );
       // SHA-256 of "sample"
       Hash:array[0..31] of TRNLUInt8=
        (
         $af,$2b,$db,$e1,$aa,$9b,$6e,$c1,$e2,$ad,$e1,$d6,
         $94,$f4,$1f,$c7,$1a,$83,$1d,$02,$68,$e9,$89,$15,
         $62,$11,$3d,$8a,$62,$ad,$d1,$bf
        );
       ExpectedR:array[0..31] of TRNLUInt8=
        (
         $ef,$d4,$8b,$2a,$ac,$b6,$a8,$fd,$11,$40,$dd,$9c,
         $d4,$5e,$81,$d6,$9d,$2c,$87,$7b,$56,$aa,$f9,$91,
         $c3,$4d,$0e,$a8,$4e,$af,$37,$16
        );
       ExpectedS:array[0..31] of TRNLUInt8=
        (
         $f7,$cb,$1c,$94,$2d,$65,$7c,$41,$d4,$36,$c7,$a1,
         $b6,$e2,$9f,$65,$f3,$e9,$00,$db,$b9,$af,$f4,$06,
         $4d,$c4,$ab,$2f,$84,$3a,$cd,$a8
        );
 var R_,S:array[0..31] of TRNLUInt8;
 begin
  if Check(TRNLTestECDSA.Sign(R_,S,PrivateKey,K,Hash,SizeOf(Hash)),
           'the stub has to be able to sign at all') then begin
   Check(TRNLMemory.SecureIsEqual(R_,ExpectedR,SizeOf(R_)) and
         TRNLMemory.SecureIsEqual(S,ExpectedS,SizeOf(S)),
         'the stub''s signer has to reproduce the RFC 6979 pair for that key and message exactly');
  end;
 end;

 // And that the key it signs with really is the one inside the leaf certificate it presents. If it
 // were not, the client would refuse every handshake here for a reason which has nothing to do with
 // what is under test.
 procedure CheckTheStubsKeyBelongsToItsCertificate;
 const K:array[0..31] of TRNLUInt8=
        (
         $11,$22,$33,$44,$55,$66,$77,$88,$99,$00,$11,$22,
         $33,$44,$55,$66,$77,$88,$99,$00,$11,$22,$33,$44,
         $55,$66,$77,$88,$99,$00,$11,$22
        );
       Message_:array[0..3] of TRNLUInt8=($01,$02,$03,$04);
 var Certificate:TRNLX509Certificate;
     Context:TRNLSHA256Context;
     Digest:TRNLSHA256Hash;
     R_,S:array[0..31] of TRNLUInt8;
 begin
  Context.Initialize;
  Context.Update(Message_,SizeOf(Message_));
  Context.Finalize(Digest);
  if Check(Certificate.Parse(TRNLTestCertificates.Leaf,SizeOf(TRNLTestCertificates.Leaf)),
           'the leaf certificate the stub presents has to parse') and
     Check(TRNLTestECDSA.Sign(R_,S,RNL_TEST_LEAF_PRIVATE_KEY,K,Digest,SizeOf(Digest)),
           'and the stub has to be able to sign with the key it claims to hold') then begin
   Check(TRNLP256.VerifySignature(Certificate.PublicKey,Certificate.PublicKeySize,
                                  Digest,SizeOf(Digest),R_,S),
         'the private key the stub signs with has to be the one in that certificate');
  end;
 end;

 // One handshake, start to finish. The clock only moves when nothing is left to deliver, so the
 // elapsed time at the end is exactly the retransmission wait and nothing else.
 function Drive(const aClient:TRNLDTLS12Client;const aServer:TRNLTestDTLSServer;
                out aElapsed:TRNLUInt64):boolean;
 const START_TIME=1000;
       STEP=1000;
       GUARD=1024;
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Now_:TRNLUInt64;
     Rounds:TRNLSizeInt;
     Moved:boolean;
 begin

  Now_:=START_TIME;
  aClient.Start(Now_);
  Rounds:=0;

  repeat
   Moved:=false;
   while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aServer.ProcessDatagram(Datagram,DatagramSize);
    Moved:=true;
   end;
   while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aClient.ProcessDatagram(Datagram,DatagramSize,Now_);
    Moved:=true;
   end;
   if not Moved then begin
    // Nothing in flight either way, so the only thing which can happen next is a timer
    inc(Now_,STEP);
    aClient.Update(Now_);
   end;
   inc(Rounds);
  until (aClient.State=RNL_DTLS12_CLIENT_STATE_ESTABLISHED) or
        (aClient.State=RNL_DTLS12_CLIENT_STATE_FAILED) or
        (Rounds>=GUARD);

  // Whatever the client had left to say, which after a failure is the alert it owes its peer
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;

  aElapsed:=Now_-START_TIME;
  result:=aClient.State=RNL_DTLS12_CLIENT_STATE_ESTABLISHED;

 end;

 procedure CheckApplicationDataFlowsBothWays(const aWhat:TRNLRawByteString;
                                             const aClient:TRNLDTLS12Client;
                                             const aServer:TRNLTestDTLSServer);
 const PAYLOAD:array[0..7] of TRNLUInt8=($de,$ad,$be,$ef,$01,$02,$03,$04);
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Received:array[0..2047] of TRNLUInt8;
     ReceivedSize:TRNLSizeInt;
 begin

  Check(aClient.Send(PAYLOAD,SizeOf(PAYLOAD)),aWhat+': the client has to be able to send');
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;
  Check(aServer.LastApplicationDataMatches(PAYLOAD,SizeOf(PAYLOAD)),
        aWhat+': what the client sent has to arrive as what it sent');

  Check(aServer.Send(PAYLOAD,SizeOf(PAYLOAD)),aWhat+': and the server has to be able to answer');
  while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aClient.ProcessDatagram(Datagram,DatagramSize,1000);
  end;
  ReceivedSize:=0;
  Check(aClient.PopApplicationData(Received,ReceivedSize,SizeOf(Received)) and
        (ReceivedSize=SizeOf(PAYLOAD)) and
        TRNLMemory.SecureIsEqual(Received,PAYLOAD,SizeOf(PAYLOAD)),
        aWhat+': and the answer has to come back out of the client the same way');

 end;

 // aExpectedElapsed is the retransmission wait, and zero for every server which answers straight
 // away. Asserted exactly rather than as an upper bound, because a handshake which quietly needed a
 // retransmission it should not have needed still completes.
 procedure Expect(const aWhat:TRNLRawByteString;
                  const aBehavior:TRNLTestDTLSServerBehavior;
                  const aExtendedMasterSecret:boolean;
                  const aExpectedElapsed:TRNLUInt64);
 var Client:TRNLDTLS12Client;
     Server:TRNLTestDTLSServer;
     Elapsed:TRNLUInt64;
 begin
  Server:=TRNLTestDTLSServer.Create(aBehavior,aExtendedMasterSecret);
  try
   Client:=TRNLDTLS12Client.Create(RandomGenerator,RNL_TEST_CERTIFICATE_HOST_NAME,
                                   Verification);
   try
    if Check(Drive(Client,Server,Elapsed),
             aWhat+' has to end in a finished handshake, and ended as "'+
             DTLSFailureName(Client.Failure)+'"') then begin
     Check(Server.ClientFinishedVerified,
           aWhat+': the server has to have accepted the client''s own Finished');
     Check(Server.UseExtendedMasterSecret=aExtendedMasterSecret,
           aWhat+': the master secret has to have been derived the way the test asked for');
     CheckEqualsInt64(TRNLInt64(Elapsed),TRNLInt64(aExpectedElapsed),
                      aWhat+': the milliseconds spent waiting for a retransmission');
     CheckApplicationDataFlowsBothWays(aWhat,Client,Server);
    end;
   finally
    FreeAndNil(Client);
   end;
  finally
   FreeAndNil(Server);
  end;
 end;

begin

 TestBegin('the DTLS 1.2 handshake completes against every server which plays fair');
 Watchdog:=TRNLTestWatchdog.Create('DTLS handshake',60000);
 try

  RandomGenerator:=TRNLRandomGenerator.Create;
  try

   FillChar(Roots,SizeOf(TRNLX509.TChainEntries),#0);
   Entry(Roots[0],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root));
   Verification.InitializeChain(RNL_TEST_CERTIFICATE_HOST_NAME,Roots,1,RNL_TEST_CERTIFICATE_NOW);

   CheckTheStubsSignerAgainstItsVector;
   CheckTheStubsKeyBelongsToItsCertificate;

   Expect('a server which does everything right',
          RNL_TEST_DTLS_SERVER_CORRECT,false,0);

   // RFC 7627. The client offers it every time; whether it happens is the server's answer, and both
   // outcomes have to work. The measured relay does echo it, and the derivation that follows is
   // pinned against that handshake in TRNLDTLS12KeySchedule.SelfTest.
   Expect('a server which echoes the extended master secret extension',
          RNL_TEST_DTLS_SERVER_CORRECT,true,0);

   // The cookie exchange is the server's to ask for. A client which only works when it is asked has
   // a state machine with one path through it, and this is the other one.
   Expect('a server which asks for no cookie at all',
          RNL_TEST_DTLS_SERVER_WITHOUT_COOKIE_EXCHANGE,false,0);

   // RFC 6347 section 4.2.1 lets a server put DTLS 1.0 in its HelloVerifyRequest whatever it is
   // about to negotiate - and openssl s_server puts it in that record's *header* as well, not only
   // in the message body. Measured on 2026-08-03: a client which insists on 1.2 in the header
   // drops the datagram, sees nothing arrive, and retransmits its ClientHello until it gives up.
   // Six datagrams out, six in, no handshake. This is the one case where the version field of a
   // record has to be read loosely, and only here: an epoch which is protected has the version in
   // what the tag covers.
   Expect('a server whose HelloVerifyRequest arrives in a DTLS 1.0 record',
          RNL_TEST_DTLS_SERVER_HELLO_VERIFY_REQUEST_IN_A_DTLS10_RECORD,false,0);

   // Every message of the flight cut into sixty four byte pieces and sent last one first, which is
   // both the fragment reassembly and the holding of messages whose turn has not come
   Expect('a server whose flight arrives backwards, in pieces',
          RNL_TEST_DTLS_SERVER_REVERSED_FRAGMENTS,false,0);

   // The same flight twice, cut at different boundaries the second time. A reassembler which counts
   // bytes instead of tracking which ones it has calls the message complete too early here.
   Expect('a server which sends every message twice, cut differently',
          RNL_TEST_DTLS_SERVER_OVERLAPPING_FRAGMENTS,false,0);

   // One whole flight lost. The client has to notice on its own and ask again, and the second
   // answer has to carry the same message sequence numbers as the first - a server which renumbered
   // them would leave the client waiting for messages which will never come.
   Expect('a server whose first flight goes missing',
          RNL_TEST_DTLS_SERVER_LOSES_ITS_FIRST_FLIGHT,false,1000);

   // And the last one, which is the harder of the two: what has to go out again there is already
   // protected, and the peer keeps a replay window over exactly those records. A client which sent
   // the same flight verbatim rather than rebuilding it would hand that window a record number it
   // has already seen, and the retransmission would be thrown away as a replay.
   Expect('a server whose last flight goes missing',
          RNL_TEST_DTLS_SERVER_LOSES_ITS_LAST_FLIGHT,false,1000);

  finally
   FreeAndNil(RandomGenerator);
  end;

 finally
  FreeAndNil(Watchdog);
 end;
 TestEnd;

end;

// The other half of the same bench: fifteen ways for a server to be broken or hostile, and the
// failure each of them has to produce. The failure and not merely a refusal, because "the server
// timed out" and "the server's certificate belongs to somebody else" are a relay which is down and
// an attack, and a client which says the same thing for both tells its caller nothing.
procedure TestDTLSHandshakeRefusesEveryBrokenServer;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;
    Roots:TRNLX509.TChainEntries;
    Verification:TRNLDTLSVerification;

 procedure Entry(out aEntry:TRNLX509ChainEntry;const aData;const aSize:TRNLSizeInt);
 begin
  aEntry.Data:=PRNLUInt8Array(TRNLPointer(@aData));
  aEntry.Size:=aSize;
 end;

 function Drive(const aClient:TRNLDTLS12Client;const aServer:TRNLTestDTLSServer):TRNLUInt64;
 const START_TIME=1000;
       STEP=1000;
       GUARD=1024;
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Now_:TRNLUInt64;
     Rounds:TRNLSizeInt;
     Moved:boolean;
 begin
  Now_:=START_TIME;
  aClient.Start(Now_);
  Rounds:=0;
  repeat
   Moved:=false;
   while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aServer.ProcessDatagram(Datagram,DatagramSize);
    Moved:=true;
   end;
   while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aClient.ProcessDatagram(Datagram,DatagramSize,Now_);
    Moved:=true;
   end;
   if not Moved then begin
    inc(Now_,STEP);
    aClient.Update(Now_);
   end;
   inc(Rounds);
  until (aClient.State=RNL_DTLS12_CLIENT_STATE_ESTABLISHED) or
        (aClient.State=RNL_DTLS12_CLIENT_STATE_FAILED) or
        (Rounds>=GUARD);
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;
  result:=Now_-START_TIME;
 end;

 // aWantedAlert is what the client has to have sent back before falling silent, or zero when it has
 // nothing to say - a peer which is told nothing keeps retransmitting for the better part of a
 // minute, and a peer which sent the alert itself must not be answered with another one.
 procedure Expect(const aWhat:TRNLRawByteString;
                  const aBehavior:TRNLTestDTLSServerBehavior;
                  const aWanted:TRNLDTLS12ClientFailure;
                  const aWantedAlert:TRNLUInt8;
                  const aExpectedElapsed:TRNLUInt64=0);
 var Client:TRNLDTLS12Client;
     Server:TRNLTestDTLSServer;
     Elapsed:TRNLUInt64;
 begin
  Server:=TRNLTestDTLSServer.Create(aBehavior,false);
  try
   Client:=TRNLDTLS12Client.Create(RandomGenerator,RNL_TEST_CERTIFICATE_HOST_NAME,
                                   Verification);
   try
    Elapsed:=Drive(Client,Server);
    CheckEqualsInt64(TRNLInt64(Elapsed),TRNLInt64(aExpectedElapsed),
                     aWhat+': the milliseconds it took to give up');
    Check(Client.State=RNL_DTLS12_CLIENT_STATE_FAILED,
          aWhat+' must not end in a finished handshake');
    Check(Client.Failure=aWanted,
          aWhat+' has to fail as "'+DTLSFailureName(aWanted)+'" and failed as "'+
          DTLSFailureName(Client.Failure)+'"');
    if aWantedAlert<>0 then begin
     Check((Server.CountAlertsReceived=1) and (Server.LastAlertDescription=aWantedAlert),
           aWhat+': the client owes its peer one alert, and that one only');
    end else begin
     Check(Server.CountAlertsReceived=0,
           aWhat+': the client has nothing to say back and must not say it');
    end;
   finally
    FreeAndNil(Client);
   end;
  finally
   FreeAndNil(Server);
  end;
 end;

begin

 TestBegin('the DTLS 1.2 handshake refuses every server which does not');
 Watchdog:=TRNLTestWatchdog.Create('DTLS handshake failures',60000);
 try

  RandomGenerator:=TRNLRandomGenerator.Create;
  try

   FillChar(Roots,SizeOf(TRNLX509.TChainEntries),#0);
   Entry(Roots[0],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root));
   Verification.InitializeChain(RNL_TEST_CERTIFICATE_HOST_NAME,Roots,1,RNL_TEST_CERTIFICATE_NOW);

   // Six transmissions and no answer to any of them. No alert: there is nobody to send one to.
   //
   // The forty seven seconds are the whole backoff schedule of RFC 6347 section 4.2.4.1 written out
   // - one second, then two, four, eight, sixteen, and sixteen again because that is the cap. A
   // client which forgot to double, or forgot the cap, gives up after six or after sixty three, and
   // nothing but this number would notice either.
   Expect('a server which never answers',
          RNL_TEST_DTLS_SERVER_SILENT,RNL_DTLS12_CLIENT_FAILURE_TIMEOUT,0,47000);

   // A second cookie request is a server asking the client to start over indefinitely
   Expect('a server which asks for a cookie twice',
          RNL_TEST_DTLS_SERVER_SECOND_HELLO_VERIFY_REQUEST,
          RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);

   // Lands on "malformed" and not on a name of its own: the ServerHello parser refuses a suite
   // which was never offered in the same breath as it refuses garbage, and the client cannot tell
   // the two apart. Saying so is better than a name which suggests it can.
   Expect('a server which picks a cipher suite nobody offered',
          RNL_TEST_DTLS_SERVER_UNOFFERED_CIPHER_SUITE,
          RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,40);

   Expect('a server which names a curve this client cannot do',
          RNL_TEST_DTLS_SERVER_UNOFFERED_CURVE,
          RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_CURVE,40);

   // A perfectly good signature over something other than what was sent, which is the shape of the
   // attack the check exists for - not a corrupted one, which any bit of noise would produce
   Expect('a server which signs something other than what it sends',
          RNL_TEST_DTLS_SERVER_BAD_KEY_EXCHANGE_SIGNATURE,
          RNL_DTLS12_CLIENT_FAILURE_BAD_KEY_EXCHANGE_SIGNATURE,51);

   Expect('a server whose leaf was signed by a stranger',
          RNL_TEST_DTLS_SERVER_UNTRUSTED_CERTIFICATE,
          RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE,42);

   Expect('a server whose certificate has expired',
          RNL_TEST_DTLS_SERVER_EXPIRED_CERTIFICATE,
          RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE,42);

   Expect('a server whose Finished does not match the transcript',
          RNL_TEST_DTLS_SERVER_WRONG_VERIFY_DATA,
          RNL_DTLS12_CLIENT_FAILURE_BAD_FINISHED,51);

   // The one which would make the whole exchange unauthenticated while looking exactly like a
   // handshake that worked: a Finished in the clear, with no key change in front of it
   Expect('a server which sends its Finished without changing the cipher spec',
          RNL_TEST_DTLS_SERVER_FINISHED_WITHOUT_CHANGE_CIPHER_SPEC,
          RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);

   // And an alert must not be answered with an alert, or two implementations doing the polite thing
   // would send them back and forth
   Expect('a server which answers with a fatal alert',
          RNL_TEST_DTLS_SERVER_FATAL_ALERT,RNL_DTLS12_CLIENT_FAILURE_ALERT,0);

  finally
   FreeAndNil(RandomGenerator);
  end;

 finally
  FreeAndNil(Watchdog);
 end;
 TestEnd;

end;
// ---------------------------------------------------------------------------------------
// The DTLS 1.3 handshake
// ---------------------------------------------------------------------------------------

// The same bench as for 1.2 one page up, and for the same reason: no socket, no thread, a virtual
// clock, and a server which can be told to be wrong in exactly one way at a time.
//
// What is harder here is the stub. In 1.3 everything from EncryptedExtensions onwards travels
// encrypted, so a stub which could not run the key schedule could not answer at all - it derives
// the same secrets the client does, signs its CertificateVerify with the ECDSA signer pinned to
// RFC 6979, and protects its own flight. A handshake completing therefore still says only that the
// two sides agree; what says they agree with anybody else are the RFC 8448 vectors underneath.
procedure TestDTLS13HandshakeCompletesAgainstEveryHonestServer;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;
    Roots:TRNLX509.TChainEntries;
    Verification:TRNLDTLSVerification;

 procedure Entry(out aEntry:TRNLX509ChainEntry;const aData;const aSize:TRNLSizeInt);
 begin
  aEntry.Data:=PRNLUInt8Array(TRNLPointer(@aData));
  aEntry.Size:=aSize;
 end;

 function Drive(const aClient:TRNLDTLS13Client;const aServer:TRNLTestDTLS13Server;
                out aElapsed:TRNLUInt64):boolean;
 const START_TIME=1000;
       STEP=1000;
       GUARD=1024;
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Now_:TRNLUInt64;
     Rounds:TRNLSizeInt;
     Moved:boolean;
 begin
  Now_:=START_TIME;
  aClient.Start(Now_);
  Rounds:=0;
  repeat
   Moved:=false;
   while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aServer.ProcessDatagram(Datagram,DatagramSize);
    Moved:=true;
   end;
   while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aClient.ProcessDatagram(Datagram,DatagramSize,Now_);
    Moved:=true;
   end;
   if not Moved then begin
    inc(Now_,STEP);
    aClient.Update(Now_);
   end;
   inc(Rounds);
  until (aClient.State=RNL_DTLS13_CLIENT_STATE_ESTABLISHED) or
        (aClient.State=RNL_DTLS13_CLIENT_STATE_FAILED) or
        (Rounds>=GUARD);
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;
  aElapsed:=Now_-START_TIME;
  result:=aClient.State=RNL_DTLS13_CLIENT_STATE_ESTABLISHED;
 end;

 procedure CheckApplicationDataFlowsBothWays(const aWhat:TRNLRawByteString;
                                             const aClient:TRNLDTLS13Client;
                                             const aServer:TRNLTestDTLS13Server);
 const PAYLOAD:array[0..7] of TRNLUInt8=($13,$13,$be,$ef,$05,$06,$07,$08);
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Received:array[0..2047] of TRNLUInt8;
     ReceivedSize:TRNLSizeInt;
 begin
  Check(aClient.Send(PAYLOAD,SizeOf(PAYLOAD)),aWhat+': the client has to be able to send');
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;
  Check(aServer.LastApplicationDataMatches(PAYLOAD,SizeOf(PAYLOAD)),
        aWhat+': what the client sent has to arrive as what it sent');
  Check(aServer.Send(PAYLOAD,SizeOf(PAYLOAD)),aWhat+': and the server has to be able to answer');
  while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aClient.ProcessDatagram(Datagram,DatagramSize,1000);
  end;
  ReceivedSize:=0;
  Check(aClient.PopApplicationData(Received,ReceivedSize,SizeOf(Received)) and
        (ReceivedSize=SizeOf(PAYLOAD)) and
        TRNLMemory.SecureIsEqual(Received,PAYLOAD,SizeOf(PAYLOAD)),
        aWhat+': and the answer has to come back out of the client the same way');
 end;

 procedure Expect(const aWhat:TRNLRawByteString;
                  const aBehavior:TRNLTestDTLS13ServerBehavior;
                  const aExpectedElapsed:TRNLUInt64);
 var Client:TRNLDTLS13Client;
     Server:TRNLTestDTLS13Server;
     Elapsed:TRNLUInt64;
 begin
  Server:=TRNLTestDTLS13Server.Create(aBehavior);
  try
   Client:=TRNLDTLS13Client.Create(RandomGenerator,RNL_TEST_CERTIFICATE_HOST_NAME,
                                   Verification);
   try
    if Check(Drive(Client,Server,Elapsed),
             aWhat+' has to end in a finished handshake, and ended as "'+
             DTLSFailureName(Client.Failure)+'"') then begin
     Check(Server.ClientFinishedVerified,
           aWhat+': the server has to have accepted the client''s own Finished');
     CheckEqualsInt64(TRNLInt64(Elapsed),TRNLInt64(aExpectedElapsed),
                      aWhat+': the milliseconds spent waiting for a retransmission');
     CheckApplicationDataFlowsBothWays(aWhat,Client,Server);
    end;
   finally
    FreeAndNil(Client);
   end;
  finally
   FreeAndNil(Server);
  end;
 end;

begin

 TestBegin('the DTLS 1.3 handshake completes against every server which plays fair');
 Watchdog:=TRNLTestWatchdog.Create('DTLS 1.3 handshake',60000);
 try
  RandomGenerator:=TRNLRandomGenerator.Create;
  try

   FillChar(Roots,SizeOf(TRNLX509.TChainEntries),#0);
   Entry(Roots[0],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root));
   Verification.InitializeChain(RNL_TEST_CERTIFICATE_HOST_NAME,Roots,1,RNL_TEST_CERTIFICATE_NOW);

   // One round trip, and the whole handshake finished in it
   Expect('a server which does everything right over x25519',
          RNL_TEST_DTLS13_SERVER_CORRECT,0);

   // The other share of the two the ClientHello carries. Which one the server takes is its
   // choice, and both paths have to reach the same place.
   Expect('a server which picks secp256r1 instead',
          RNL_TEST_DTLS13_SERVER_SECP256R1,0);

   // The flight cut into sixty four byte pieces and sent last one first, which exercises both the
   // fragment reassembly and the holding back of messages whose turn has not come - and here they
   // arrive encrypted, so every piece has to survive the record layer first
   Expect('a server whose flight arrives backwards, in pieces',
          RNL_TEST_DTLS13_SERVER_REVERSED_FRAGMENTS,0);

   // One whole flight lost, and the second copy has to carry the same message sequence numbers
   Expect('a server whose flight goes missing once',
          RNL_TEST_DTLS13_SERVER_LOSES_ITS_FLIGHT,1000);

  finally
   FreeAndNil(RandomGenerator);
  end;
 finally
  FreeAndNil(Watchdog);
 end;
 TestEnd;

end;

// The other half: ten ways for a 1.3 server to be broken or hostile, and the failure each has to
// produce.
procedure TestDTLS13HandshakeRefusesEveryBrokenServer;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;
    Roots:TRNLX509.TChainEntries;
    Verification:TRNLDTLSVerification;

 procedure Entry(out aEntry:TRNLX509ChainEntry;const aData;const aSize:TRNLSizeInt);
 begin
  aEntry.Data:=PRNLUInt8Array(TRNLPointer(@aData));
  aEntry.Size:=aSize;
 end;

 function Drive(const aClient:TRNLDTLS13Client;const aServer:TRNLTestDTLS13Server):TRNLUInt64;
 const START_TIME=1000;
       STEP=1000;
       GUARD=1024;
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Now_:TRNLUInt64;
     Rounds:TRNLSizeInt;
     Moved:boolean;
 begin
  Now_:=START_TIME;
  aClient.Start(Now_);
  Rounds:=0;
  repeat
   Moved:=false;
   while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aServer.ProcessDatagram(Datagram,DatagramSize);
    Moved:=true;
   end;
   while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aClient.ProcessDatagram(Datagram,DatagramSize,Now_);
    Moved:=true;
   end;
   if not Moved then begin
    inc(Now_,STEP);
    aClient.Update(Now_);
   end;
   inc(Rounds);
  until (aClient.State=RNL_DTLS13_CLIENT_STATE_ESTABLISHED) or
        (aClient.State=RNL_DTLS13_CLIENT_STATE_FAILED) or
        (Rounds>=GUARD);
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;
  result:=Now_-START_TIME;
 end;

 procedure Expect(const aWhat:TRNLRawByteString;
                  const aBehavior:TRNLTestDTLS13ServerBehavior;
                  const aWanted:TRNLDTLS12ClientFailure;
                  const aExpectedElapsed:TRNLUInt64=0);
 var Client:TRNLDTLS13Client;
     Server:TRNLTestDTLS13Server;
     Elapsed:TRNLUInt64;
 begin
  Server:=TRNLTestDTLS13Server.Create(aBehavior);
  try
   Client:=TRNLDTLS13Client.Create(RandomGenerator,RNL_TEST_CERTIFICATE_HOST_NAME,
                                   Verification);
   try
    Elapsed:=Drive(Client,Server);
    CheckEqualsInt64(TRNLInt64(Elapsed),TRNLInt64(aExpectedElapsed),
                     aWhat+': the milliseconds it took to give up');
    Check(Client.State=RNL_DTLS13_CLIENT_STATE_FAILED,
          aWhat+' must not end in a finished handshake');
    Check(Client.Failure=aWanted,
          aWhat+' has to fail as "'+DTLSFailureName(aWanted)+'" and failed as "'+
          DTLSFailureName(Client.Failure)+'"');
   finally
    FreeAndNil(Client);
   end;
  finally
   FreeAndNil(Server);
  end;
 end;

begin

 TestBegin('the DTLS 1.3 handshake refuses every server which does not');
 Watchdog:=TRNLTestWatchdog.Create('DTLS 1.3 handshake failures',60000);
 try
  RandomGenerator:=TRNLRandomGenerator.Create;
  try

   FillChar(Roots,SizeOf(TRNLX509.TChainEntries),#0);
   Entry(Roots[0],TRNLTestCertificates.Root,SizeOf(TRNLTestCertificates.Root));
   Verification.InitializeChain(RNL_TEST_CERTIFICATE_HOST_NAME,Roots,1,RNL_TEST_CERTIFICATE_NOW);

   // The same backoff schedule as 1.2, and the same forty seven seconds
   Expect('a server which never answers',
          RNL_TEST_DTLS13_SERVER_SILENT,RNL_DTLS12_CLIENT_FAILURE_TIMEOUT,47000);

   // A retry has nothing to ask for: both shares went out in the first ClientHello, so it can only
   // name one this client already sent - which RFC 8446 section 4.1.4 forbids - or one it cannot do
   Expect('a server which answers with a HelloRetryRequest',
          RNL_TEST_DTLS13_SERVER_HELLO_RETRY_REQUEST,
          RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_CURVE);

   Expect('a server which picks a cipher suite nobody offered',
          RNL_TEST_DTLS13_SERVER_UNOFFERED_CIPHER_SUITE,
          RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE);

   // Without supported_versions it is not a 1.3 ServerHello at all, whatever else it says
   Expect('a server which leaves supported_versions out',
          RNL_TEST_DTLS13_SERVER_WITHOUT_SUPPORTED_VERSIONS,
          RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE);

   Expect('a server which names a group nobody offered',
          RNL_TEST_DTLS13_SERVER_UNOFFERED_GROUP,
          RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_CURVE);

   // A perfectly good signature over a transcript which is not the one that happened
   Expect('a server which signs the wrong transcript',
          RNL_TEST_DTLS13_SERVER_BAD_CERTIFICATE_VERIFY,
          RNL_DTLS12_CLIENT_FAILURE_BAD_KEY_EXCHANGE_SIGNATURE);

   Expect('a server whose leaf was signed by a stranger',
          RNL_TEST_DTLS13_SERVER_UNTRUSTED_CERTIFICATE,
          RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE);

   Expect('a server whose Finished does not match the transcript',
          RNL_TEST_DTLS13_SERVER_WRONG_VERIFY_DATA,
          RNL_DTLS12_CLIENT_FAILURE_BAD_FINISHED);

   // Every message well formed, and the order wrong. The transcript is what makes this fatal:
   // hashing them as they came would give a different Finished on each side.
   Expect('a server which sends its flight out of order',
          RNL_TEST_DTLS13_SERVER_MESSAGES_OUT_OF_ORDER,
          RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE);

   Expect('a server which answers with a fatal alert',
          RNL_TEST_DTLS13_SERVER_FATAL_ALERT,RNL_DTLS12_CLIENT_FAILURE_ALERT);

  finally
   FreeAndNil(RandomGenerator);
  end;
 finally
  FreeAndNil(Watchdog);
 end;
 TestEnd;

end;

// ---------------------------------------------------------------------------------------
// A relay one owns oneself: pinning instead of a chain
// ---------------------------------------------------------------------------------------
// TLS 1.3 over a stream, against a server stub which can be wrong on purpose
// ---------------------------------------------------------------------------------------

function TLS13StateName(const aState:TRNLTLS13ClientState):TRNLRawByteString;
begin
 result:=TRNLRawByteString(GetEnumName(TypeInfo(TRNLTLS13ClientState),Ord(aState)));
end;

function TLS13FailureName(const aFailure:TRNLDTLS12ClientFailure):TRNLRawByteString;
begin
 result:=TRNLRawByteString(GetEnumName(TypeInfo(TRNLDTLS12ClientFailure),Ord(aFailure)));
end;

function TLS13BehaviorName(const aBehavior:TRNLTestTLS13ServerBehavior):TRNLRawByteString;
begin
 result:=TRNLRawByteString(GetEnumName(TypeInfo(TRNLTestTLS13ServerBehavior),Ord(aBehavior)));
end;

// Moves bytes both ways until neither side has anything left, aChunkSize at a time. A chunk of one
// byte is what makes every record and every handshake message arrive in pieces, which a client that
// only ever looked at whole reads would never survive.
procedure TLS13Exchange(const aClient:TRNLTLS13Client;const aServer:TRNLTestTLS13Server;
                        const aChunkSize:TRNLSizeInt);
var Buffer:array[0..65535] of TRNLUInt8;
    Size,Limit:TRNLSizeInt;
    Moved:boolean;
begin
 Limit:=aChunkSize;
 if (Limit<1) or (Limit>SizeOf(Buffer)) then begin
  Limit:=SizeOf(Buffer);
 end;
 repeat
  Moved:=false;
  while aClient.OutgoingSize>0 do begin
   Size:=aClient.PopOutgoing(Buffer,Limit);
   aServer.ProcessIncoming(Buffer,Size);
   Moved:=true;
  end;
  while aServer.OutgoingSize>0 do begin
   Size:=aServer.PopOutgoing(Buffer,Limit);
   aClient.ProcessIncoming(Buffer,Size);
   Moved:=true;
  end;
 until not Moved;
end;

function TLS13PopAll(const aClient:TRNLTLS13Client):TRNLRawByteString;
var Size:TRNLSizeInt;
begin
 result:='';
 Size:=aClient.ApplicationDataSize;
 if Size>0 then begin
  SetLength(result,Size);
  aClient.PopApplicationData(result[1],Size);
 end;
end;

procedure TLS13ChainVerification(out aVerification:TRNLDTLSVerification);
var Roots:TRNLX509.TChainEntries;
begin
 FillChar(Roots,SizeOf(Roots),#0);
 Roots[0].Data:=PRNLUInt8Array(TRNLPointer(@TRNLTestCertificates.Root[0]));
 Roots[0].Size:=SizeOf(TRNLTestCertificates.Root);
 aVerification.InitializeChain(RNL_TEST_CERTIFICATE_HOST_NAME,Roots,1,RNL_TEST_CERTIFICATE_NOW);
end;

// Every honest server, each delivered in whole pieces, and the plainest one also a byte at a time
// and seven bytes at a time. Then application data both ways, and close_notify both ways.
procedure TestTLS13HandshakeCompletesAgainstEveryHonestServer;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;
    Verification:TRNLDTLSVerification;

 procedure Run(const aBehavior:TRNLTestTLS13ServerBehavior;const aChunkSize:TRNLSizeInt;
               const aCipherSuite:TRNLUInt16);
 var Client:TRNLTLS13Client;
     Server:TRNLTestTLS13Server;
     Name:TRNLRawByteString;
     Data:TRNLRawByteString;
 begin
  Name:=TLS13BehaviorName(aBehavior)+' in pieces of '+TRNLRawByteString(IntToStr(aChunkSize));
  Server:=TRNLTestTLS13Server.Create(aBehavior,RandomGenerator);
  Client:=TRNLTLS13Client.Create(RandomGenerator,RNL_TEST_CERTIFICATE_HOST_NAME,Verification,
                                 RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED);
  try
   Client.Start;
   TLS13Exchange(Client,Server,aChunkSize);
   if not CheckEqualsRawByteString(TLS13StateName(Client.State),
                                   TLS13StateName(RNL_TLS13_CLIENT_STATE_ESTABLISHED),
                                   Name+': the handshake has to complete') then begin
    Info(Name+': failure '+TLS13FailureName(Client.Failure)+', alert sent '+
         TRNLRawByteString(IntToStr(Client.SentAlertDescription))+', alert received '+
         TRNLRawByteString(IntToStr(Client.AlertDescription)));
    exit;
   end;
   Check(Server.HandshakeComplete and not Server.SawFailure,
         Name+': and the server has to have taken the client''s Finished without objection');
   CheckEqualsInt64(Client.CipherSuite,aCipherSuite,Name+': the suite has to be the server''s choice');
   CheckEqualsRawByteString(Client.Protocol,RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED,
                            Name+': and the protocol the one ALPN settled on');

   case aBehavior of
    RNL_TEST_TLS13_SERVER_HELLO_RETRY_WITH_COOKIE:begin
     Check((Server.CountClientHellos=2) and Server.ClientHelloHadCookie,
           Name+': the retry has to have been answered with a second ClientHello carrying the cookie');
    end;
    RNL_TEST_TLS13_SERVER_REQUESTS_CLIENT_CERTIFICATE:begin
     Check(Server.ClientSentEmptyCertificate,
           Name+': a client without a certificate has to say so with an empty one, in the transcript '+
           'its Finished was then checked against');
    end;
    else begin
     // Nothing beyond the handshake itself to look at for the others
    end;
   end;

   Data:='a request from the client, '+Name;
   Client.Send(Data[1],length(Data));
   TLS13Exchange(Client,Server,aChunkSize);
   CheckEqualsRawByteString(Server.TakeReceived,Data,Name+': application data has to reach the server');

   if aBehavior=RNL_TEST_TLS13_SERVER_TICKET_AND_KEY_UPDATE then begin
    Check((Client.KeyUpdatesReceived=1) and Server.ClientAnsweredKeyUpdate,
          Name+': the KeyUpdate has to have been taken, and answered because it asked to be');
    Data:='and after the update, '+Name;
    Client.Send(Data[1],length(Data));
    TLS13Exchange(Client,Server,aChunkSize);
    CheckEqualsRawByteString(Server.TakeReceived,Data,
                             Name+': and what the client writes after it has to be under its new keys');
   end;

   Data:='a response from the server, '+Name;
   Server.Send(Data);
   TLS13Exchange(Client,Server,aChunkSize);
   CheckEqualsRawByteString(TLS13PopAll(Client),Data,Name+': and the server''s has to reach the client');

   Client.Close;
   TLS13Exchange(Client,Server,aChunkSize);
   Check(Server.ClientClosed,Name+': the client''s close_notify has to arrive');
   Server.SendCloseNotify;
   TLS13Exchange(Client,Server,aChunkSize);
   CheckEqualsRawByteString(TLS13StateName(Client.State),TLS13StateName(RNL_TLS13_CLIENT_STATE_CLOSED),
                            Name+': and the server''s has to close the client''s side');
  finally
   FreeAndNil(Client);
   FreeAndNil(Server);
  end;
 end;

begin

 TestBegin('the TLS 1.3 handshake completes against every server which plays fair');
 Watchdog:=TRNLTestWatchdog.Create('tls13 honest',120000);
 RandomGenerator:=TRNLRandomGenerator.Create;
 try

  TLS13ChainVerification(Verification);

  Run(RNL_TEST_TLS13_SERVER_CORRECT,65536,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_CORRECT,7,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_CORRECT,1,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_CHACHA20,65536,TRNLTLS13CipherSuite.CHACHA20_POLY1305_SHA256);
  Run(RNL_TEST_TLS13_SERVER_AES256,65536,TRNLTLS13CipherSuite.AES_256_GCM_SHA384);
  Run(RNL_TEST_TLS13_SERVER_SECP256R1,65536,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_HELLO_RETRY_WITH_COOKIE,65536,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_ONE_BYTE_RECORDS,65536,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_PADDED_RECORDS,65536,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_REQUESTS_CLIENT_CERTIFICATE,65536,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);
  Run(RNL_TEST_TLS13_SERVER_TICKET_AND_KEY_UPDATE,65536,TRNLTLS13CipherSuite.AES_128_GCM_SHA256);

 finally
  FreeAndNil(RandomGenerator);
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// The real clients exercise address validation, retransmission and both application directions.
procedure TestDTLSServer;
type // Each buffer holds one complete datagram, including its record header.
     TBuffer=array[0..2047] of TRNLUInt8;
const // The echo includes a zero byte and bytes outside ASCII.
      Payload:array[0..4] of TRNLUInt8=
       (
        $00,
        $01,
        $80,
        $ff,
        $02
       );
      RandomOffset=TRNLDTLS12Record.HeaderSize+TRNLDTLS12Handshake.HeaderSize+2;
var Generator:TRNLRandomGenerator;
    Credentials:TRNLTLS13ServerCredentials;
    Listener:TRNLDTLSListener;
    Verification:TRNLDTLSVerification;
    Peer,Other:TRNLAddress;

 // A new association shares the same listener and certificate as the previous one.
 procedure Run(const aModern:boolean);
 var Client12:TRNLDTLS12Client;
     Client13:TRNLDTLS13Client;
     Server:TRNLDTLSServer;
     Datagram,Reply,Received:TBuffer;
     Size,ReplySize,ReceivedSize,RecordIndex,CookieEnd:TRNLSizeInt;
     PlainSize:TRNLSizeUInt;
     ModernOnly:TRNLDTLSListener;
     Sent:boolean;
     Now_:TRNLTime;

  // Each client is driven by the same synthetic clock.
  function NextDatagram:boolean;
  begin
   if aModern then begin
    result:=Client13.PopOutgoingDatagram(Datagram,Size,SizeOf(Datagram));
   end else begin
    result:=Client12.PopOutgoingDatagram(Datagram,Size,SizeOf(Datagram));
   end;
  end;

  // A cookie is valid for just one address and one ClientHello.
  procedure Reject(const aPeer:TRNLAddress;const aNow:TRNLTime);
  var Unexpected:TRNLDTLSServer;
  begin
   Unexpected:=Listener.Accept(aPeer,Datagram,Size,aNow,Reply,ReplySize,SizeOf(Reply));
   Check((Unexpected=nil) and (ReplySize=0),'Invalid retry receives no answer');
   Unexpected.Free;
  end;

  // Datagram loss is simulated by draining a complete flight without delivery.
  procedure Deliver(const aDrop:boolean);
  begin
   while Server.PopOutgoingDatagram(Reply,ReplySize,SizeOf(Reply)) do begin
    Check(ReplySize<=TRNLDTLSServer.MaximumDatagramSize,'Server flight respects the datagram budget');
    if not aDrop then begin
     if aModern then begin
      Client13.ProcessDatagram(Reply,ReplySize,Now_);
     end else begin
      Client12.ProcessDatagram(Reply,ReplySize,Now_);
     end;
    end;
   end;
  end;

 begin
  Client12:=nil;
  Client13:=nil;
  Server:=nil;
  Now_:=100;
  try
   if aModern then begin
    Client13:=TRNLDTLS13Client.Create(Generator,RNL_TEST_CERTIFICATE_HOST_NAME,Verification);
    Client13.Start(Now_);
   end else begin
    Client12:=TRNLDTLS12Client.Create(Generator,RNL_TEST_CERTIFICATE_HOST_NAME,Verification);
    Client12.Start(Now_);
   end;

   // There is no association until a valid second ClientHello arrives.
   if not Check(NextDatagram,'ClientHello sent') then begin
    exit;
   end;
   if not aModern then begin
    ModernOnly:=TRNLDTLSListener.Create(Generator,Credentials,false);
    try
     Server:=ModernOnly.Accept(Peer,Datagram,Size,Now_,Reply,ReplySize,SizeOf(Reply));
     if not Check((Server=nil) and (ReplySize=0),'DTLS 1.3 only listener ignores DTLS 1.2') then begin
      exit;
     end;
    finally
     ModernOnly.Free;
    end;
   end;
   Server:=Listener.Accept(Peer,Datagram,Size,Now_,Reply,ReplySize,SizeOf(Reply));
   if not Check((Server=nil) and (ReplySize>0) and (ReplySize<=3*Size),'Stateless cookie challenge') then begin
    exit;
   end;
   if aModern then begin
    Client13.ProcessDatagram(Reply,ReplySize,Now_);
   end else begin
    Client12.ProcessDatagram(Reply,ReplySize,Now_);
   end;
   if not Check(NextDatagram,'ClientHello repeated with cookie') then begin
    exit;
   end;
   Reject(Other,Now_);
   Reject(Peer,60200);

   // The cookie ends the modern offer. The legacy one follows an empty session ID.
   if aModern then begin
    CookieEnd:=Size-1;
   end else begin
    CookieEnd:=RandomOffset+TRNLDTLS12ClientHello.RandomSize+1+TRNLDTLS12ClientHello.MaximumCookieSize;
   end;
   Datagram[CookieEnd]:=Datagram[CookieEnd] xor 1;
   Reject(Peer,Now_);
   Datagram[CookieEnd]:=Datagram[CookieEnd] xor 1;
   Datagram[RandomOffset]:=Datagram[RandomOffset] xor 1;
   Reject(Peer,Now_);
   Datagram[RandomOffset]:=Datagram[RandomOffset] xor 1;
   dec(Size);
   Reject(Peer,Now_);
   inc(Size);
   Server:=Listener.Accept(Peer,Datagram,Size,Now_,Reply,ReplySize,SizeOf(Reply));
   if not Check(assigned(Server) and (ReplySize=0),'Verified ClientHello creates a server') then begin
    exit;
   end;
   Check(Server.ServerName=RNL_TEST_CERTIFICATE_HOST_NAME,'Server sees the requested name');
   Check(not Server.Send(Payload,SizeOf(Payload)),'Application data waits for Finished');

   // The server repeats its lost certificate flight under fresh record numbers.
   Deliver(true);
   Server.Update(1099);
   Check(not Server.PopOutgoingDatagram(Reply,ReplySize,SizeOf(Reply)),'No early retransmission');
   Now_:=1100;
   Server.Update(Now_);
   if aModern then begin
    // Missing EncryptedExtensions leaves the remaining records buffered and acknowledged.
    RecordIndex:=0;
    while Server.PopOutgoingDatagram(Reply,ReplySize,SizeOf(Reply)) do begin
     inc(RecordIndex);
     if RecordIndex<>2 then begin
      Client13.ProcessDatagram(Reply,ReplySize,Now_);
      while NextDatagram do begin
       Server.ProcessDatagram(Peer,Datagram,Size,Now_);
      end;
     end;
    end;
    Now_:=3100;
    Server.Update(Now_);
    if not Check(Server.PopOutgoingDatagram(Reply,ReplySize,SizeOf(Reply)),'Missing record repeated') then begin
     exit;
    end;
    Client13.ProcessDatagram(Reply,ReplySize,Now_);
    Check(not Server.PopOutgoingDatagram(Reply,ReplySize,SizeOf(Reply)),'Acknowledged records omitted');
   end;
   Deliver(false);
   while NextDatagram do begin
    Server.ProcessDatagram(Peer,Datagram,Size,Now_);
   end;
   if not Check(Server.State=TRNLDTLSServerState.Established,'Server verified client Finished') then begin
    exit;
   end;

   // Losing the final ACK or CCS and Finished must not strand the client.
   Deliver(true);
   Now_:=TRNLUInt64(Now_)+1000;
   if aModern then begin
    Client13.Update(Now_);
   end else begin
    Client12.Update(Now_);
   end;
   if not Check(NextDatagram,'Client repeats its final flight') then begin
    exit;
   end;
   Server.ProcessDatagram(Peer,Datagram,Size,Now_);
   while NextDatagram do begin
    Server.ProcessDatagram(Peer,Datagram,Size,Now_);
   end;
   Deliver(false);
   if aModern then begin
    Client13.Update(10000);
    Check(not NextDatagram,'Authenticated ACK cancels the client timer');
    Sent:=Client13.Send(Payload,SizeOf(Payload));
   end else begin
    Sent:=Client12.Send(Payload,SizeOf(Payload));
   end;
   if not Check(Sent and NextDatagram,'Client writes protected data') then begin
    exit;
   end;

   // A plaintext record never delivers application data after the handshake.
   Check(TRNLDTLS12Record.WritePlain(Reply,PlainSize,SizeOf(Reply),0,100,
                                     TRNLDTLSRecord.CONTENT_TYPE_APPLICATION_DATA,Payload,SizeOf(Payload)),
         'Plaintext fixture fits');
   Server.ProcessDatagram(Peer,Reply,PlainSize,Now_);
   if aModern then begin
    Client13.ProcessDatagram(Reply,PlainSize,Now_);
    Check(not Client13.PopApplicationData(Received,ReceivedSize,SizeOf(Received)),'Client ignores plaintext');
   end;

   // Wrong peer, failed authentication and duplicates cannot consume a valid record.
   Server.ProcessDatagram(Other,Datagram,Size,Now_);
   Datagram[Size-1]:=Datagram[Size-1] xor 1;
   Server.ProcessDatagram(Peer,Datagram,Size,Now_);
   Check(not Server.PopApplicationData(Received,ReceivedSize,SizeOf(Received)),'Bad records discarded');
   Datagram[Size-1]:=Datagram[Size-1] xor 1;
   Server.ProcessDatagram(Peer,Datagram,Size,Now_);
   Server.ProcessDatagram(Peer,Datagram,Size,Now_);
   Check(not Server.PopApplicationData(Received,ReceivedSize,1),'Short buffer leaves data queued');
   Check(Server.PopApplicationData(Received,ReceivedSize,SizeOf(Received)) and
         (ReceivedSize=SizeOf(Payload)) and TRNLMemory.SecureIsEqual(Received,Payload,ReceivedSize),
         'Server receives the original bytes');
   Check(not Server.PopApplicationData(Received,ReceivedSize,SizeOf(Received)),'Replay discarded');

   // The response uses independent keys and a separate sequence space.
   Check(not Server.Send(Received,TRNLDTLSServer.MaximumApplicationSize+1),'Oversized response rejected');
   Check(Server.Send(Payload,SizeOf(Payload)),'Server writes protected data');
   Deliver(false);
   if aModern then begin
    Sent:=Client13.PopApplicationData(Received,ReceivedSize,SizeOf(Received));
   end else begin
    Sent:=Client12.PopApplicationData(Received,ReceivedSize,SizeOf(Received));
   end;
   Check(Sent and (ReceivedSize=SizeOf(Payload)) and TRNLMemory.SecureIsEqual(Received,Payload,ReceivedSize),
         'Client receives the original bytes');
   Server.Close;
   Check(not Server.Send(Payload,SizeOf(Payload)),'Closed server cannot send');
  finally
   Server.Free;
   Client13.Free;
   Client12.Free;
  end;
 end;

begin
 TestBegin('DTLS 1.2 and 1.3 servers validate cookies and recover from lost flights');
 Generator:=TRNLRandomGenerator.Create;
 Credentials:=nil;
 Listener:=nil;
 try
  Peer:=TRNLAddress.CreateFromString('127.0.0.1:4141');
  Other:=Peer;
  inc(Other.Port);
  TLS13ChainVerification(Verification);
  Credentials:=TestServerCredentials;
  Listener:=TRNLDTLSListener.Create(Generator,Credentials);
  Run(false);
  Run(true);
 finally
  Listener.Free;
  Credentials.Free;
  Generator.Free;
  TestEnd;
 end;
end;

// A local server can keep the same PEM identity until it gains a name or needs renewal.
procedure TestSelfSignedServerCredentials;
const // The backdated start is in 2049 and the end uses GeneralizedTime.
      Issued=TRNLInt64(2524608000);
      Day=86400;
      CertificateLabel:TRNLRawByteString='-----BEGIN CERTIFICATE-----';
      KeyLabel:TRNLRawByteString='-----BEGIN PRIVATE KEY-----';
var Certificate,Key,OtherCertificate,OtherKey:TRNLRawByteString;
    Fingerprint,MisleadingDNS:TRNLRawByteString;
    Credentials,Loaded,Other:TRNLTLS13ServerCredentials;
    Store:TRNLX509TrustStore;
    Entry:TRNLX509ChainEntry;
    Chain:TRNLX509.TChainEntries;
    Leaf:TRNLX509Certificate;
    Rejected:boolean;

 // Malformed input must not yield usable key material.
 procedure InvalidName(const aName:TRNLRawByteString);
 var Invalid:TRNLTLS13ServerCredentials;
     Text,Secret:TRNLRawByteString;
     Failed:boolean;
 begin
  Failed:=false;
  try
   Invalid:=TRNLTLS13ServerCredentials.CreateSelfSigned('localhost',[aName],Text,Secret);
   Invalid.Free;
  except
   on ERNL do begin
    Failed:=true;
   end;
  end;
  Check(Failed and (Text='') and (Secret=''),'invalid alternative name rejected');
 end;

begin
 TestBegin('self-signed server credentials round-trip and cover DNS names and numeric addresses');
 Store:=TRNLX509TrustStore.Create;
 Credentials:=nil;
 Loaded:=nil;
 Other:=nil;
 try
  Credentials:=TRNLTLS13ServerCredentials.CreateSelfSigned('Local server',
                                                           ['localhost','box.local','127.0.0.1','::1',
                                                            '2001:db8::1234','::ffff:192.0.2.1'],
                                                           Certificate,Key,false,730,Issued);
  Check(Copy(Certificate,1,length(CertificateLabel))=CertificateLabel,'certificate PEM label');
  Check(Copy(Key,1,length(KeyLabel))=KeyLabel,'unencrypted PKCS #8 label');
  Fingerprint:=Credentials.FingerprintSHA256;
  Check((length(Fingerprint)=95) and (Fingerprint[3]=':'),'SHA-256 fingerprint format');
  Loaded:=TRNLTLS13ServerCredentials.FromPEM(Certificate,Key);
  CheckEqualsRawByteString(Loaded.FingerprintSHA256,Fingerprint,'fingerprint survives PEM reload');

  // A real signature verifies under the public key in the generated certificate.
  if Check(Store.AddPEM(Certificate)=1,'one generated leaf') then begin
   Entry:=Store[0];
   if Check(Leaf.Parse(Entry.Data^[0],Entry.Size),'the generated leaf parses') then begin
    Check(TRNLX509.IsIssuedBy(Leaf,Leaf) and TRNLX509.VerifySignature(Leaf,Leaf),'valid self-signature');
    Check(Leaf.HasBasicConstraints and not Leaf.IsCertificateAuthority,'a leaf by default');
    Check(Leaf.HasKeyUsage and (Leaf.KeyUsage=TRNLX509Certificate.KEY_USAGE_DIGITAL_SIGNATURE) and
          Leaf.HasExtendedKeyUsage and Leaf.AllowsServerAuthentication,'server key usage');
    CheckEqualsInt64(Leaf.NotBefore,Issued-3600,'one hour clock tolerance');
    CheckEqualsInt64(Leaf.NotAfter,Issued+(730*Day),'valid for the requested interval');
    FillChar(Chain,SizeOf(TRNLX509.TChainEntries),#0);
    Chain[0]:=Entry;
    Check(TRNLX509.VerifyChain(Chain,1,[Entry],1,'127.0.0.1',Issued,Leaf)=RNL_X509_VERDICT_ACCEPTED,
          'an explicitly trusted leaf authenticates its IPv4 address');
    Check(TRNLX509.VerifyChain(Chain,1,[],0,'localhost',Issued,Leaf)=RNL_X509_VERDICT_UNTRUSTED_ROOT,
          'self-signing alone cannot establish trust');

    // A numeric reference must match an iPAddress, even if a DNS entry has the same spelling.
    MisleadingDNS:=' '#9'127.0.0.1';
    MisleadingDNS[1]:=AnsiChar(TRNLX509Certificate.GENERAL_NAME_DNS);
    Leaf.SubjectAlternativeNames:=@MisleadingDNS[1];
    Leaf.SubjectAlternativeNamesSize:=length(MisleadingDNS);
    Check(not TRNLX509.MatchesHostName(Leaf,'127.0.0.1'),'a DNS name cannot stand in for an IP address');
   end;
  end;

  // IP comparison uses network bytes and DNS comparison is case insensitive.
  Check(Loaded.Covers(['LOCALHOST','box.local','127.0.0.1','0:0:0:0:0:0:0:1',
                       '2001:0DB8:0:0:0:0:0:1234','::ffff:c000:201'],30*Day,Issued),'all alternative names');
  Check(not Loaded.Covers(['localhost','new.local'],0,Issued),'new DNS name requires renewal');
  Check(not Loaded.Covers(['127.0.0.2'],0,Issued),'new IPv4 address requires renewal');
  Check(not Loaded.Covers(['::2'],0,Issued),'new IPv6 address requires renewal');
  Check(not Loaded.Covers(['localhost'],0,Issued-3601),'not yet valid');
  Check(Loaded.Covers(['localhost'],30*Day,Issued+(700*Day)-1),'more than a month remains');
  Check(not Loaded.Covers(['localhost'],30*Day,Issued+(700*Day)),'renew at the exact threshold');
  Check(not Loaded.Covers(['localhost'],0,Issued+(730*Day)),'expired leaf');

  // A local trust anchor uses the same server profile with explicit CA constraints.
  Other:=TRNLTLS13ServerCredentials.CreateSelfSigned('Local server',['localhost'],OtherCertificate,OtherKey,true);
  Check(Other.Covers(['localhost'],30*Day),'system time and default lifetime');
  Check(Other.FingerprintSHA256<>Fingerprint,'new certificate has its own identity');
  if Check(Store.AddPEM(OtherCertificate)=1,'another independent certificate') then begin
   Entry:=Store[Store.Count-1];
   Check(Leaf.Parse(Entry.Data^[0],Entry.Size) and TRNLX509.VerifySignature(Leaf,Leaf) and
         Leaf.IsCertificateAuthority and Leaf.HasPathLengthConstraint and (Leaf.PathLengthConstraint=0) and
         ((Leaf.KeyUsage and TRNLX509Certificate.KEY_USAGE_KEY_CERT_SIGN)<>0),'opt-in CA with path length zero');
  end;
  Rejected:=false;
  try
   TRNLTLS13ServerCredentials.FromPEM(Certificate,OtherKey).Free;
  except
   on ERNL do begin
    Rejected:=true;
   end;
  end;
  Check(Rejected,'a fresh key cannot open the earlier certificate');

  // Malformed DNS and IP strings cannot add an unintended identity.
  InvalidName('');
  InvalidName('host'#0'.local');
  InvalidName('host,IP:127.0.0.1');
  InvalidName('a..b');
  InvalidName('.example');
  InvalidName('test-.example');
  InvalidName('*.example');
  InvalidName(TRNLRawByteString(StringOfChar('a',64))+'.example');
  InvalidName('999.0.0.1');
  InvalidName('127.00.0.1');
  InvalidName('2001::db8::1');
  InvalidName('::12345');
  InvalidName('::ffff:192.0.2.300');
  InvalidName('::1%lo');
  InvalidName('1:2:3:4:5:6:7:8::');
 finally
  if length(Key)>0 then begin
   FillChar(Key[1],length(Key),#0);
  end;
  if length(OtherKey)>0 then begin
   FillChar(OtherKey[1],length(OtherKey),#0);
  end;
  Other.Free;
  Loaded.Free;
  Credentials.Free;
  Store.Free;
  TestEnd;
 end;
end;

// Both real stream endpoints exchange the generated test chain, traffic updates and application data.
procedure TestTLS13Server;
const // A payload large enough to cross several record boundaries.
      PayloadSize=(TRNLTLS13Record.MaximumPlainTextSize*3)+23;
var Generator:TRNLRandomGenerator;
    Credentials:TRNLTLS13ServerCredentials;
    Client:TRNLTLS13Client;
    Server:TRNLTLS13Server;
    Verification:TRNLDTLSVerification;
    Data,Received:TRNLRawByteString;
    Watchdog:TRNLTestWatchdog;

 // The endpoints exchange a single flight in pieces of the requested size.
 procedure Transfer(const aSource,aDestination:TRNLTLS13Connection;const aLimit:TRNLSizeInt);
 var Buffer:TRNLUInt8DynamicArray;
     Size:TRNLSizeInt;
 begin
  SetLength(Buffer,aLimit);
  while aSource.OutgoingSize>0 do begin
   Size:=aSource.PopOutgoing(Buffer[0],aLimit);
   aDestination.ProcessIncoming(Buffer[0],Size);
  end;
 end;

 // A fresh pair shares the listener's credentials across independent handshakes.
 procedure StartPair(const aProtocols:TRNLRawByteString);
 begin
  FreeAndNil(Client);
  FreeAndNil(Server);
  Client:=TRNLTLS13Client.Create(Generator,RNL_TEST_CERTIFICATE_HOST_NAME,Verification,aProtocols);
  Server:=TRNLTLS13Server.Create(Generator,Credentials,'http/1.1');
  Server.Start;
  Client.Start;
 end;

 // A split inside the handshake header tests record reassembly independently of short TCP reads.
 procedure FragmentHello;
 const // The first two bytes of the handshake header arrive in the first record.
       PrefixSize=TRNLTLS13Record.HeaderSize+2;
 var Flight:TRNLUInt8DynamicArray;
     Size,Index:TRNLSizeInt;
 begin
  Size:=Client.OutgoingSize;
  SetLength(Flight,Size+TRNLTLS13Record.HeaderSize);
  Client.PopOutgoing(Flight[0],Size);
  Move(Flight[PrefixSize],Flight[PrefixSize+TRNLTLS13Record.HeaderSize],Size-PrefixSize);
  Move(Flight[0],Flight[PrefixSize],TRNLTLS13Record.HeaderSize);
  TRNLMemoryAccess.StoreBigEndianUInt16(Flight[3],2);
  TRNLMemoryAccess.StoreBigEndianUInt16(Flight[PrefixSize+3],TRNLUInt16(Size-PrefixSize));
  for Index:=0 to high(Flight) do begin
   Server.ProcessIncoming(Flight[Index],1);
  end;
 end;

 // The transport can deliver one byte per read and coalesce Finished with the first request.
 procedure RoundTrip;
 var Index:TRNLSizeInt;
 begin
  StartPair('h2,http/1.1');
  FragmentHello;
  Check(Server.State=TRNLTLS13Phase.Handshake,'The server waits for client Finished');
  Data:='x';
  Check(not Server.Send(Data[1],1),'The server rejects writes before client Finished');
  Transfer(Server,Client,1);
  Check(Client.State=RNL_TLS13_CLIENT_STATE_ESTABLISHED,'The client authenticated the test chain and signature');
  CheckEqualsRawByteString(Client.Protocol,'http/1.1','The client saw the negotiated HTTP protocol');
  CheckEqualsRawByteString(Server.ServerName,RNL_TEST_CERTIFICATE_HOST_NAME,'The server received the SNI name');

  // The unconsumed handshake bytes and the first protected request share one read.
  SetLength(Data,PayloadSize);
  for Index:=1 to length(Data) do begin
   Data[Index]:=TRNLRawByteChar(Index and 255);
  end;
  Check(Client.Send(Data[1],length(Data)),'The first request is queued behind Finished');
  Transfer(Client,Server,65536);
  Check(Server.State=TRNLTLS13Phase.Established,'The server authenticated the client Finished');
  CheckEqualsInt64(Server.ApplicationDataSize,PayloadSize,'The entire request crossed the key change');
  SetLength(Received,PayloadSize);
  CheckEqualsInt64(Server.PopApplicationData(Received[1],5),5,'The handler reads a short prefix');
  CheckEqualsInt64(Server.PopApplicationData(Received[6],PayloadSize-5),PayloadSize-5,'The suffix stays available');
  CheckEqualsRawByteString(Received,Data,'The server received the original binary data');

  // Both ends can request an update and immediately send data under the new keys.
  Check(Server.UpdateKeys and Server.Send(Data[1],length(Data)),'An update precedes the server response');
  Transfer(Server,Client,1000);
  CheckEqualsRawByteString(TLS13PopAll(Client),Data,'The response uses the updated server keys');
  Transfer(Client,Server,3);
  Check(Client.UpdateKeys and Client.Send(Data[1],1),'The client also requests an update');
  Transfer(Client,Server,3);
  Transfer(Server,Client,3);
  CheckEqualsInt64(Server.ApplicationDataSize,1,'The server reads under the new client keys');
  CheckEqualsInt64(Server.KeyUpdatesReceived,2,'The server received one response and one request');
  CheckEqualsInt64(Client.KeyUpdatesReceived,2,'The client received one request and one response');

  // A peer close ends only the read direction.
  Client.Close;
  Transfer(Client,Server,1);
  Check(Server.State=TRNLTLS13Phase.Closed,'The server saw close_notify');
  Check(Server.Send(Data[1],1),'A final response is possible after the peer closed its write side');
  Server.Close;
  Check(not Server.Send(Data[1],1),'A local close prevents further writes');
  Transfer(Server,Client,1);
  Check(Client.State=RNL_TLS13_CLIENT_STATE_CLOSED,'The client saw close_notify');
  CheckEqualsInt64(Client.ApplicationDataSize,1,'The final response precedes close_notify');
 end;

 // The wrong key must fail at credential creation, before a handshake can be attempted.
 procedure RejectKey;
 var Leaf:TRNLX509ChainEntry;
     Wrong:TRNLTLS13Scalar;
     Invalid:TRNLTLS13ServerCredentials;
 begin
  Leaf.Data:=@TRNLTestCertificates.Leaf[0];
  Leaf.Size:=SizeOf(TRNLTestCertificates.Leaf);
  FillChar(Wrong,SizeOf(Wrong),#1);
  try
   Invalid:=TRNLTLS13ServerCredentials.Create([Leaf],Wrong,SizeOf(Wrong));
   Invalid.Free;
   Check(false,'An unrelated private key was accepted');
  except
   on ERNL do begin
    Check(true,'An unrelated private key was refused');
   end;
  end;
 end;

 // A complete handshake header must fit the configured limit before the body is buffered.
 procedure RejectFraming;
 const // A compatibility record is only valid after the first ClientHello.
       EarlyCCS=TRNLRawByteString(#20#3#3#0#1#1);
       // A declared ClientHello body of 131073 bytes.
       TooLarge=TRNLRawByteString(#22#3#3#0#4#1#2#0#1);
 begin
  StartPair('');
  Server.ProcessIncoming(EarlyCCS[1],length(EarlyCCS));
  CheckEqualsInt64(Server.SentAlertDescription,TRNLTLS13Server.ALERT_UNEXPECTED_MESSAGE,'Premature CCS');
  StartPair('');
  Server.ProcessIncoming(TooLarge[1],length(TooLarge));
  CheckEqualsInt64(Server.SentAlertDescription,TRNLTLS13Server.ALERT_DECODE_ERROR,'Oversized ClientHello');
 end;

 // The tests locate extensions by their framing so they remain independent of extension order.
 procedure RejectHello;
 var Flight:TRNLUInt8DynamicArray;
     Reader,Extensions:TRNLTLSReader;
     Bytes,Share,Versions:PRNLUInt8Array;
     Kind:TRNLUInt16;
     Size,Start:TRNLSizeInt;

  // Every modification starts with a fresh server and must fail before any key is installed.
  procedure Reject(const aAlert:TRNLUInt8;const aReason:TRNLRawByteString);
  begin
   FreeAndNil(Server);
   Server:=TRNLTLS13Server.Create(Generator,Credentials,'http/1.1');
   Server.Start;
   Server.ProcessIncoming(Flight[0],length(Flight));
   Check(Server.State=TRNLTLS13Phase.Failed,aReason);
   CheckEqualsInt64(Server.SentAlertDescription,aAlert,aReason);
  end;

 begin
  // The client sends a single plaintext record with one handshake message.
  StartPair('http/1.1');
  SetLength(Flight,Client.OutgoingSize);
  Client.PopOutgoing(Flight[0],length(Flight));
  Start:=TRNLTLS13Record.HeaderSize+4;
  Reader.Initialize(Flight[Start],length(Flight)-Start);
  if not Check(Reader.ReadBytes(Bytes,2+TRNLTLS13ClientHello.RandomSize) and Reader.ReadVector8(Bytes,Size) and
               Reader.ReadVector16(Bytes,Size) and Reader.ReadVector8(Bytes,Size) and
               Reader.ReadVector16(Bytes,Size) and Reader.AtEnd,'The client hello is well framed') then begin
   exit;
  end;
  Extensions.Initialize(Bytes^[0],Size);
  Share:=nil;
  Versions:=nil;
  while Extensions.ReadUInt16(Kind) and Extensions.ReadVector16(Bytes,Size) do begin
   if (Kind=TRNLTLS13ClientHello.EXTENSION_KEY_SHARE) and (Size>=6+SizeOf(TRNLKey)) then begin
    Share:=Bytes;
   end else if (Kind=TRNLTLS13ClientHello.EXTENSION_SUPPORTED_VERSIONS) and (Size=3) then begin
    Versions:=Bytes;
   end;
  end;
  if not Check(assigned(Share) and assigned(Versions),'The client offers key shares and TLS 1.3') then begin
   exit;
  end;

  // A legacy version, an unknown group and an all-zero peer key each have their own check.
  Versions^[2]:=3;
  Reject(TRNLTLS13Server.ALERT_PROTOCOL_VERSION,'TLS 1.2 as the only supported version');
  Versions^[2]:=4;
  TRNLMemoryAccess.StoreBigEndianUInt16(Share^[2],$aaaa);
  Reject(TRNLTLS13Server.ALERT_ILLEGAL_PARAMETER,'Share outside supported_groups');
  TRNLMemoryAccess.StoreBigEndianUInt16(Share^[2],TRNLDTLS13ClientHello.GROUP_X25519);
  FillChar(Share^[6],SizeOf(TRNLKey),#0);
  Reject(TRNLTLS13Server.ALERT_ILLEGAL_PARAMETER,'All-zero X25519 share');
  TRNLMemoryAccess.StoreBigEndianUInt16(Share^[0],0);
  Reject(TRNLTLS13Server.ALERT_DECODE_ERROR,'Trailing data inside key_share');
 end;

 // A damaged Finished is followed by valid application data. Neither can establish the connection.
 procedure RejectFinished;
 var Flight:TRNLUInt8DynamicArray;
     Last:PRNLUInt8;
 begin
  StartPair('');
  Transfer(Client,Server,1024);
  Transfer(Server,Client,1024);
  Check(Client.State=RNL_TLS13_CLIENT_STATE_ESTABLISHED,'A peer without ALPN can connect');
  SetLength(Flight,Client.OutgoingSize);
  if Check(length(Flight)>0,'Client Finished is queued') then begin
   Client.PopOutgoing(Flight[0],length(Flight));
   Last:=@Flight[high(Flight)];
   Last^:=Last^ xor 1;
   Server.ProcessIncoming(Flight[0],length(Flight));
   Client.Send(Flight[0],1);
   Transfer(Client,Server,1024);
   Check(Server.State=TRNLTLS13Phase.Failed,'A damaged Finished fails the handshake permanently');
   CheckEqualsInt64(Server.ApplicationDataSize,0,'No unauthenticated data reached the handler');
   Transfer(Server,Client,1024);
   CheckEqualsInt64(Client.AlertDescription,TRNLTLS13Server.ALERT_BAD_RECORD_MAC,'The client read the protected alert');
  end;
 end;

begin
 TestBegin('the TLS 1.3 server authenticates the handshake and exchanges protected streams');
 Watchdog:=TRNLTestWatchdog.Create('TLS server',30000);
 Generator:=TRNLRandomGenerator.Create;
 Credentials:=nil;
 Client:=nil;
 Server:=nil;
 try
  TLS13ChainVerification(Verification);
  Credentials:=TestServerCredentials;
  RejectKey;
  RoundTrip;
  RejectFraming;
  RejectHello;
  RejectFinished;

  // A client offering only HTTP/2 must never reach an HTTP/1.1 handler.
  StartPair('h2');
  Transfer(Client,Server,7);
  Transfer(Server,Client,7);
  Check(Server.State=TRNLTLS13Phase.Failed,'No ALPN overlap fails the handshake');
  CheckEqualsInt64(Client.AlertDescription,TRNLTLS13Server.ALERT_NO_APPLICATION_PROTOCOL,'The client saw ALPN fail');
 finally
  Server.Free;
  Client.Free;
  Credentials.Free;
  Generator.Free;
  Watchdog.Free;
  TestEnd;
 end;
end;

// Every broken server, and for each the reason the client gives and the alert it sends. The alert
// is held against what arrived at the stub, not only against what the client says it sent - an
// alert queued under the wrong keys would look the same from the client's side.
procedure TestTLS13HandshakeRefusesEveryBrokenServer;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;
    Verification:TRNLDTLSVerification;

 procedure Expect(const aBehavior:TRNLTestTLS13ServerBehavior;
                  const aFailure:TRNLDTLS12ClientFailure;
                  const aAlert:TRNLUInt8);
 var Client:TRNLTLS13Client;
     Server:TRNLTestTLS13Server;
     Name:TRNLRawByteString;
 begin
  Name:=TLS13BehaviorName(aBehavior);
  Server:=TRNLTestTLS13Server.Create(aBehavior,RandomGenerator);
  Client:=TRNLTLS13Client.Create(RandomGenerator,RNL_TEST_CERTIFICATE_HOST_NAME,Verification,
                                 RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED);
  try
   Client.Start;
   TLS13Exchange(Client,Server,65536);
   CheckEqualsRawByteString(TLS13StateName(Client.State),TLS13StateName(RNL_TLS13_CLIENT_STATE_FAILED),
                            Name+': the client has to give up');
   CheckEqualsRawByteString(TLS13FailureName(Client.Failure),TLS13FailureName(aFailure),
                            Name+': for this reason');
   CheckEqualsInt64(Client.SentAlertDescription,aAlert,Name+': with this alert');
   if aAlert<>0 then begin
    CheckEqualsInt64(Server.AlertFromClient,aAlert,Name+': and the alert has to have arrived');
   end;
  finally
   FreeAndNil(Client);
   FreeAndNil(Server);
  end;
 end;

begin

 TestBegin('the TLS 1.3 handshake refuses every server which does not');
 Watchdog:=TRNLTestWatchdog.Create('tls13 broken',120000);
 RandomGenerator:=TRNLRandomGenerator.Create;
 try

  TLS13ChainVerification(Verification);

  Expect(RNL_TEST_TLS13_SERVER_TLS12_ONLY,RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_VERSION,70);
  Expect(RNL_TEST_TLS13_SERVER_WRONG_SESSION_ID_ECHO,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,47);
  Expect(RNL_TEST_TLS13_SERVER_UNOFFERED_CIPHER_SUITE,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,47);
  Expect(RNL_TEST_TLS13_SERVER_UNSOLICITED_SERVER_HELLO_EXTENSION,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,110);
  Expect(RNL_TEST_TLS13_SERVER_HELLO_RETRY_FOR_OFFERED_GROUP,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,47);
  Expect(RNL_TEST_TLS13_SERVER_HELLO_RETRY_EMPTY,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,47);
  Expect(RNL_TEST_TLS13_SERVER_SECOND_HELLO_RETRY,RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);
  Expect(RNL_TEST_TLS13_SERVER_UNSOLICITED_ENCRYPTED_EXTENSION,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,110);
  Expect(RNL_TEST_TLS13_SERVER_UNOFFERED_PROTOCOL,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,47);
  Expect(RNL_TEST_TLS13_SERVER_BAD_CERTIFICATE_VERIFY,RNL_DTLS12_CLIENT_FAILURE_BAD_KEY_EXCHANGE_SIGNATURE,51);
  Expect(RNL_TEST_TLS13_SERVER_PKCS1_CERTIFICATE_VERIFY,RNL_DTLS12_CLIENT_FAILURE_BAD_KEY_EXCHANGE_SIGNATURE,47);
  Expect(RNL_TEST_TLS13_SERVER_UNTRUSTED_CERTIFICATE,RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE,42);
  Expect(RNL_TEST_TLS13_SERVER_WRONG_VERIFY_DATA,RNL_DTLS12_CLIENT_FAILURE_BAD_FINISHED,51);
  Expect(RNL_TEST_TLS13_SERVER_MESSAGES_OUT_OF_ORDER,RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);
  Expect(RNL_TEST_TLS13_SERVER_PLAINTEXT_AFTER_SERVER_HELLO,RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);
  Expect(RNL_TEST_TLS13_SERVER_HANDSHAKE_SPANS_KEY_CHANGE,RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);
  Expect(RNL_TEST_TLS13_SERVER_BAD_RECORD_TAG,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,20);
  Expect(RNL_TEST_TLS13_SERVER_OVERSIZED_RECORD,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,22);
  Expect(RNL_TEST_TLS13_SERVER_FATAL_ALERT,RNL_DTLS12_CLIENT_FAILURE_ALERT,0);
  Expect(RNL_TEST_TLS13_SERVER_CLOSE_NOTIFY_IN_HANDSHAKE,RNL_DTLS12_CLIENT_FAILURE_ALERT,0);
  Expect(RNL_TEST_TLS13_SERVER_APPLICATION_DATA_BEFORE_FINISHED,RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);
  Expect(RNL_TEST_TLS13_SERVER_CHANGE_CIPHER_SPEC_AFTER_HANDSHAKE,RNL_DTLS12_CLIENT_FAILURE_UNEXPECTED_MESSAGE,10);
  Expect(RNL_TEST_TLS13_SERVER_INVALID_KEY_UPDATE,RNL_DTLS12_CLIENT_FAILURE_MALFORMED_MESSAGE,47);

 finally
  FreeAndNil(RandomGenerator);
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------

// The case pinning exists for, driven all the way through a real handshake: a relay with no
// certificate authority above it, no trustworthy clock, and a name which is whatever DNS says
// today. Nothing is configured but the fingerprint of the certificate it presents.
//
// The sharpest of the three below is the expired one. In chain mode that certificate is refused
// outright and the test one page up says so; pinned, the same bytes are the peer that was meant,
// and the clock is never consulted. If pinning did quietly keep any of the chain checks, that
// case would fail - which is what makes it worth having rather than only the happy path.
procedure TestDTLSPinnedRelayNeedsNoChainOrClock;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;

 function Drive(const aClient:TRNLDTLS12Client;const aServer:TRNLTestDTLSServer):boolean;
 const GUARD=1024;
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Now_:TRNLUInt64;
     Rounds:TRNLSizeInt;
     Moved:boolean;
 begin
  Now_:=1000;
  aClient.Start(Now_);
  Rounds:=0;
  repeat
   Moved:=false;
   while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aServer.ProcessDatagram(Datagram,DatagramSize);
    Moved:=true;
   end;
   while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aClient.ProcessDatagram(Datagram,DatagramSize,Now_);
    Moved:=true;
   end;
   if not Moved then begin
    inc(Now_,1000);
    aClient.Update(Now_);
   end;
   inc(Rounds);
  until (aClient.State=RNL_DTLS12_CLIENT_STATE_ESTABLISHED) or
        (aClient.State=RNL_DTLS12_CLIENT_STATE_FAILED) or
        (Rounds>=GUARD);
  result:=aClient.State=RNL_DTLS12_CLIENT_STATE_ESTABLISHED;
 end;

 procedure Expect(const aWhat:TRNLRawByteString;
                  const aBehavior:TRNLTestDTLSServerBehavior;
                  const aVerification:TRNLDTLSVerification;
                  const aWanted:boolean;
                  const aWantedVerdict:TRNLX509Verdict);
 var Client:TRNLDTLS12Client;
     Server:TRNLTestDTLSServer;
 begin
  Server:=TRNLTestDTLSServer.Create(aBehavior,false);
  try
   // The name given here is what goes out in server_name and is deliberately one nothing checks
   // against: in fingerprint mode the peer is decided by its bytes and not by what it is called
   Client:=TRNLDTLS12Client.Create(RandomGenerator,'whatever.example',aVerification);
   try
    if aWanted then begin
     Check(Drive(Client,Server),aWhat+' has to end in a finished handshake');
    end else begin
     Check(not Drive(Client,Server),aWhat+' must not end in a finished handshake');
    end;
    if not aWanted then begin
     Check(Client.CertificateVerdict=aWantedVerdict,
           aWhat+': and the verdict has to say which way it failed');
    end;
   finally
    FreeAndNil(Client);
   end;
  finally
   FreeAndNil(Server);
  end;
 end;

var Verification:TRNLDTLSVerification;
    Fingerprint:TRNLDTLSVerification.TFingerprint;
    Wrong:TRNLDTLSVerification.TFingerprint;
begin

 TestBegin('a pinned relay needs no chain, no clock and no name');
 Watchdog:=TRNLTestWatchdog.Create('DTLS pinning',60000);
 try
  RandomGenerator:=TRNLRandomGenerator.Create;
  try

   // Nothing but the fingerprint of the certificate the stub presents
   TRNLDTLSVerification.ComputeFingerprint(Fingerprint,TRNLTestCertificates.Leaf,
                                           SizeOf(TRNLTestCertificates.Leaf));
   Verification.InitializeFingerprints;
   Check(Verification.AddFingerprint(Fingerprint),'the pin has to go in');
   Expect('a relay pinned by its certificate',RNL_TEST_DTLS_SERVER_CORRECT,
          Verification,true,RNL_X509_VERDICT_ACCEPTED);

   // The same relay, one bit of the pin different
   Move(Fingerprint,Wrong,SizeOf(Wrong));
   Wrong[0]:=Wrong[0] xor 1;
   Verification.InitializeFingerprints;
   Check(Verification.AddFingerprint(Wrong),'the wrong pin has to go in too');
   Expect('a relay whose certificate is not the pinned one',RNL_TEST_DTLS_SERVER_CORRECT,
          Verification,false,RNL_X509_VERDICT_FINGERPRINT_MISMATCH);

   // And the one which makes the difference visible: a certificate whose validity ran out long
   // before the clock this suite uses. The chain test refuses it; pinned it is simply the peer.
   TRNLDTLSVerification.ComputeFingerprint(Fingerprint,TRNLTestCertificates.LeafExpired,
                                           SizeOf(TRNLTestCertificates.LeafExpired));
   Verification.InitializeFingerprints;
   Check(Verification.AddFingerprint(Fingerprint),'the pin of the expired one has to go in');
   Expect('a relay whose pinned certificate expired',RNL_TEST_DTLS_SERVER_EXPIRED_CERTIFICATE,
          Verification,true,RNL_X509_VERDICT_ACCEPTED);

  finally
   FreeAndNil(RandomGenerator);
  end;
 finally
  FreeAndNil(Watchdog);
 end;
 TestEnd;

end;


// ---------------------------------------------------------------------------------------
// A bare key instead of a certificate
// ---------------------------------------------------------------------------------------

// RFC 7250 lets a peer send its SubjectPublicKeyInfo where a certificate would go. That is the
// natural other half of pinning: a certificate which exists only to carry a key, signed by nobody
// in particular, is a wrapper around the one thing a pin was ever going to look at anyway.
//
// It is off by default and only offered where pinning is what recognises the peer, so the first
// thing worth showing is that both halves of that rule hold - a client which did not offer the
// extension has to refuse a bare key even when the key is the right one, because a server may only
// pick from the list it was given. That case is the whole reason the switch is a switch.
//
// The rest is the same discipline as everywhere else here: a key which is recognised, one which is
// a key but somebody else's, one which is named but is not a key at all, a certificate type nobody
// offered, and - in 1.3, where the framing allows a list - two keys where one is allowed, since two
// keys are two peers and picking one of them would be the client deciding who it is talking to.
procedure TestDTLSRawPublicKeyStandsInForACertificate;
var Watchdog:TRNLTestWatchdog;
    RandomGenerator:TRNLRandomGenerator;
    Pinned,Stranger:TRNLDTLSVerification;

 function Drive12(const aClient:TRNLDTLS12Client;const aServer:TRNLTestDTLSServer):boolean;
 const START_TIME=1000;
       STEP=1000;
       GUARD=1024;
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Now_:TRNLUInt64;
     Rounds:TRNLSizeInt;
     Moved:boolean;
 begin
  Now_:=START_TIME;
  aClient.Start(Now_);
  Rounds:=0;
  repeat
   Moved:=false;
   while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aServer.ProcessDatagram(Datagram,DatagramSize);
    Moved:=true;
   end;
   while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aClient.ProcessDatagram(Datagram,DatagramSize,Now_);
    Moved:=true;
   end;
   if not Moved then begin
    inc(Now_,STEP);
    aClient.Update(Now_);
   end;
   inc(Rounds);
  until (aClient.State=RNL_DTLS12_CLIENT_STATE_ESTABLISHED) or
        (aClient.State=RNL_DTLS12_CLIENT_STATE_FAILED) or
        (Rounds>=GUARD);
  // What the client had left to say when it stopped, which is where the alert is. Without this
  // the last datagram of the exchange - the only one which says why - never arrives.
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;
  result:=aClient.State=RNL_DTLS12_CLIENT_STATE_ESTABLISHED;
 end;

 function Drive13(const aClient:TRNLDTLS13Client;const aServer:TRNLTestDTLS13Server):boolean;
 const START_TIME=1000;
       STEP=1000;
       GUARD=1024;
 var Datagram:array[0..2047] of TRNLUInt8;
     DatagramSize:TRNLSizeInt;
     Now_:TRNLUInt64;
     Rounds:TRNLSizeInt;
     Moved:boolean;
 begin
  Now_:=START_TIME;
  aClient.Start(Now_);
  Rounds:=0;
  repeat
   Moved:=false;
   while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aServer.ProcessDatagram(Datagram,DatagramSize);
    Moved:=true;
   end;
   while aServer.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
    aClient.ProcessDatagram(Datagram,DatagramSize,Now_);
    Moved:=true;
   end;
   if not Moved then begin
    inc(Now_,STEP);
    aClient.Update(Now_);
   end;
   inc(Rounds);
  until (aClient.State=RNL_DTLS13_CLIENT_STATE_ESTABLISHED) or
        (aClient.State=RNL_DTLS13_CLIENT_STATE_FAILED) or
        (Rounds>=GUARD);
  while aClient.PopOutgoingDatagram(Datagram,DatagramSize,SizeOf(Datagram)) do begin
   aServer.ProcessDatagram(Datagram,DatagramSize);
  end;
  result:=aClient.State=RNL_DTLS13_CLIENT_STATE_ESTABLISHED;
 end;

 procedure Expect12(const aWhat:TRNLRawByteString;
                    const aBehavior:TRNLTestDTLSServerBehavior;
                    const aVerification:TRNLDTLSVerification;
                    const aWanted:boolean;
                    const aWantedVerdict:TRNLX509Verdict;
                    const aWantedAlert:TRNLUInt8=0);
 var Client:TRNLDTLS12Client;
     Server:TRNLTestDTLSServer;
 begin
  Server:=TRNLTestDTLSServer.Create(aBehavior,false);
  try
   Client:=TRNLDTLS12Client.Create(RandomGenerator,'whatever.example',aVerification);
   try
    if aWanted then begin
     Check(Drive12(Client,Server),'DTLS 1.2, '+aWhat+' has to end in a finished handshake');
    end else begin
     Check(not Drive12(Client,Server),'DTLS 1.2, '+aWhat+' must not end in a finished handshake');
     Check(Client.CertificateVerdict=aWantedVerdict,
           'DTLS 1.2, '+aWhat+': and the verdict has to say which way it failed');
     if aWantedAlert<>0 then begin
      // Read off the server rather than off the client: what matters is the alert which actually
      // went out, and it is the only thing that separates refusing at the ServerHello from
      // refusing four messages later - two different mistakes on the server's part
      CheckEqualsInt64(Server.LastAlertDescription,aWantedAlert,
                       'DTLS 1.2, '+aWhat+': and the alert which went out has to name the right one');
     end;
    end;
   finally
    FreeAndNil(Client);
   end;
  finally
   FreeAndNil(Server);
  end;
 end;

 procedure Expect13(const aWhat:TRNLRawByteString;
                    const aBehavior:TRNLTestDTLS13ServerBehavior;
                    const aVerification:TRNLDTLSVerification;
                    const aWanted:boolean;
                    const aWantedVerdict:TRNLX509Verdict;
                    const aWantedAlert:TRNLUInt8=0);
 var Client:TRNLDTLS13Client;
     Server:TRNLTestDTLS13Server;
 begin
  Server:=TRNLTestDTLS13Server.Create(aBehavior);
  try
   Client:=TRNLDTLS13Client.Create(RandomGenerator,'whatever.example',aVerification);
   try
    if aWanted then begin
     Check(Drive13(Client,Server),'DTLS 1.3, '+aWhat+' has to end in a finished handshake');
    end else begin
     Check(not Drive13(Client,Server),'DTLS 1.3, '+aWhat+' must not end in a finished handshake');
     Check(Client.CertificateVerdict=aWantedVerdict,
           'DTLS 1.3, '+aWhat+': and the verdict has to say which way it failed');
     if aWantedAlert<>0 then begin
      CheckEqualsInt64(Server.LastAlertDescription,aWantedAlert,
                       'DTLS 1.3, '+aWhat+': and the alert which went out has to name the right one');
     end;
    end;
   finally
    FreeAndNil(Client);
   end;
  finally
   FreeAndNil(Server);
  end;
 end;

const // What both stubs send for the malformed case: a SEQUENCE header promising eighty nine bytes
      // with four of them there. Pinned below, so that being recognised and being readable can be
      // told apart - which is the one thing pinning never replaced.
      NOT_A_KEY:array[0..3] of TRNLUInt8=($30,$59,$30,$13);
var Fingerprint:TRNLDTLSVerification.TFingerprint;
    Refusing,PinnedCertificate,PinnedGarbage,Chain:TRNLDTLSVerification;
    Roots:TRNLX509.TChainEntries;
    Leaf:TRNLX509Certificate;
begin

 TestBegin('a bare public key stands in for a certificate where it was offered');
 Watchdog:=TRNLTestWatchdog.Create('DTLS raw public key',60000);
 try
  RandomGenerator:=TRNLRandomGenerator.Create;
  try

   // Pinned to the key itself rather than to a certificate carrying it, which is what an operator
   // would read off their own server
   TRNLDTLSVerification.ComputeFingerprint(Fingerprint,
                                           TRNLTestCertificates.LeafPublicKeyInfo,
                                           SizeOf(TRNLTestCertificates.LeafPublicKeyInfo));
   Pinned.InitializeFingerprints;
   Check(Pinned.AddFingerprint(Fingerprint),'the pin of the bare key has to go in');
   Pinned.AllowRawPublicKey:=true;

   // The same configuration in every respect but the switch. Everything it refuses, it refuses
   // for that one reason.
   Refusing:=Pinned;
   Refusing.AllowRawPublicKey:=false;

   // A pin on somebody else's key, so that a key which is not the pinned one is a different case
   // from bytes which are not a key
   TRNLDTLSVerification.ComputeFingerprint(Fingerprint,
                                           TRNLTestCertificates.StrangerPublicKeyInfo,
                                           SizeOf(TRNLTestCertificates.StrangerPublicKeyInfo));
   Stranger.InitializeFingerprints;
   Check(Stranger.AddFingerprint(Fingerprint),'the pin of the stranger''s key has to go in');
   Stranger.AllowRawPublicKey:=true;

   // A pin on the four bytes the malformed case actually sends, so that it gets past the
   // fingerprint and fails at the reader
   TRNLDTLSVerification.ComputeFingerprint(Fingerprint,NOT_A_KEY,SizeOf(NOT_A_KEY));
   PinnedGarbage.InitializeFingerprints;
   Check(PinnedGarbage.AddFingerprint(Fingerprint),'the pin of the four bytes has to go in');
   PinnedGarbage.AllowRawPublicKey:=true;

   // And a pin on the certificate the honest stubs present, for the case where the extension is
   // offered and the relay simply has a certificate
   TRNLDTLSVerification.ComputeFingerprint(Fingerprint,TRNLTestCertificates.Leaf,
                                           SizeOf(TRNLTestCertificates.Leaf));
   PinnedCertificate.InitializeFingerprints;
   Check(PinnedCertificate.AddFingerprint(Fingerprint),'the pin of the certificate has to go in');
   PinnedCertificate.AllowRawPublicKey:=true;

   Expect12('a relay which sends the pinned bare key',
            RNL_TEST_DTLS_SERVER_RAW_PUBLIC_KEY,Pinned,true,RNL_X509_VERDICT_ACCEPTED);
   Expect13('a relay which sends the pinned bare key',
            RNL_TEST_DTLS13_SERVER_RAW_PUBLIC_KEY,Pinned,true,RNL_X509_VERDICT_ACCEPTED);

   // The switch, and what it is for: the very same server and the very same key, refused because
   // nothing asked for it
   // Refused at the hello, not at the certificate, which is what the alert says: an extension
   // that was never offered is a mistake the server made before it sent anything
   Expect12('a bare key nobody offered to take',
            RNL_TEST_DTLS_SERVER_RAW_PUBLIC_KEY_UNASKED,Refusing,false,
            RNL_X509_VERDICT_RAW_PUBLIC_KEY_NOT_OFFERED,
            TRNLDTLS12Client.ALERT_UNSUPPORTED_EXTENSION);
   Expect13('a bare key nobody offered to take',
            RNL_TEST_DTLS13_SERVER_RAW_PUBLIC_KEY_UNASKED,Refusing,false,
            RNL_X509_VERDICT_RAW_PUBLIC_KEY_NOT_OFFERED,
            TRNLDTLS13Client.ALERT_UNSUPPORTED_EXTENSION);

   // Offering the extension must not cost anything where it is not taken up: the same relay with
   // the same certificate, talking to a client which would have accepted a bare key
   Expect12('a relay which has a certificate and was offered the choice',
            RNL_TEST_DTLS_SERVER_CORRECT,PinnedCertificate,true,RNL_X509_VERDICT_ACCEPTED);
   Expect13('a relay which has a certificate and was offered the choice',
            RNL_TEST_DTLS13_SERVER_CORRECT,PinnedCertificate,true,RNL_X509_VERDICT_ACCEPTED);

   // Offered, and answered with a third thing. A different mistake and a different alert.
   Expect12('a certificate type which was never in the list',
            RNL_TEST_DTLS_SERVER_UNKNOWN_CERTIFICATE_TYPE,Pinned,false,
            RNL_X509_VERDICT_RAW_PUBLIC_KEY_NOT_OFFERED,
            TRNLDTLS12Client.ALERT_ILLEGAL_PARAMETER);
   Expect13('a certificate type which was never in the list',
            RNL_TEST_DTLS13_SERVER_UNKNOWN_CERTIFICATE_TYPE,Pinned,false,
            RNL_X509_VERDICT_RAW_PUBLIC_KEY_NOT_OFFERED,
            TRNLDTLS13Client.ALERT_ILLEGAL_PARAMETER);

   Expect12('a bare key which is not the pinned one',
            RNL_TEST_DTLS_SERVER_RAW_PUBLIC_KEY_STRANGER,Pinned,false,
            RNL_X509_VERDICT_FINGERPRINT_MISMATCH);
   Expect13('a bare key which is not the pinned one',
            RNL_TEST_DTLS13_SERVER_RAW_PUBLIC_KEY_STRANGER,Pinned,false,
            RNL_X509_VERDICT_FINGERPRINT_MISMATCH);

   // Recognised and still refused: the pin says which bytes were expected, not that they are a
   // key, and the signature has to be checked with something
   Expect12('bytes which were pinned and are not a key',
            RNL_TEST_DTLS_SERVER_RAW_PUBLIC_KEY_MALFORMED,PinnedGarbage,false,
            RNL_X509_VERDICT_MALFORMED);
   Expect13('bytes which were pinned and are not a key',
            RNL_TEST_DTLS13_SERVER_RAW_PUBLIC_KEY_MALFORMED,PinnedGarbage,false,
            RNL_X509_VERDICT_MALFORMED);

   Expect13('two bare keys where one is allowed',
            RNL_TEST_DTLS13_SERVER_RAW_PUBLIC_KEY_TWO_ENTRIES,Pinned,false,
            RNL_X509_VERDICT_MALFORMED);

   // The verifier is public, and a caller may reach it without a handshake in front of it. Both
   // clients refuse an unoffered bare key at the hello and never get this far, so the guard inside
   // it is only ever reached from outside - which is exactly where it has to hold.
   Check(Refusing.VerifyRawPublicKey(TRNLTestCertificates.LeafPublicKeyInfo,
                                     SizeOf(TRNLTestCertificates.LeafPublicKeyInfo),
                                     Leaf)=RNL_X509_VERDICT_RAW_PUBLIC_KEY_NOT_OFFERED,
         'the verifier refuses a bare key which the configuration never asked for, pin or no pin');

   Chain.InitializeChain(RNL_TEST_CERTIFICATE_HOST_NAME,Roots,0,RNL_TEST_CERTIFICATE_NOW);
   Chain.AllowRawPublicKey:=true;
   Check(Chain.VerifyRawPublicKey(TRNLTestCertificates.LeafPublicKeyInfo,
                                  SizeOf(TRNLTestCertificates.LeafPublicKeyInfo),
                                  Leaf)=RNL_X509_VERDICT_RAW_PUBLIC_KEY_NOT_OFFERED,
         'and in chain mode as well, where there is nothing to judge a bare key by');

  finally
   FreeAndNil(RandomGenerator);
  end;
 finally
  FreeAndNil(Watchdog);
 end;
 TestEnd;

end;

// ---------------------------------------------------------------------------------------
// Channel numbers come back
// ---------------------------------------------------------------------------------------

// A channel replaces the 36 byte Send indication around every datagram with a 4 byte header, and
// there are sixteen thousand numbers to hand out. That sounds like plenty until an allocation lives
// for days and cycles through peers: without ever letting one go, a long lived client runs out and
// silently falls back to the expensive framing for the rest of its life. Refreshing a binding towards
// a peer nobody talks to any more also costs a request every five minutes for nothing.
//
// So a channel which has carried nothing for a while is let go of, and its number comes back - but
// not immediately. RFC 8656 section 12 wants the old binding to have expired at the server plus five
// minutes on top before the same number may mean a different peer, so that a datagram still in flight
// cannot be delivered to the wrong one.
//
// Driven straight through TRNLTURNNetwork rather than through a TRNLHost, because what is under test
// is the bookkeeping and not a connection. The two timeouts are settable for exactly this reason.
procedure TestTURNChannelNumbersAreReleasedAndReused;
const TURN_HOST='203.0.113.8';
      TURN_PORT=3481;
      RELAYED_HOST='198.51.100.40';
      PEER_A_HOST='127.0.0.1';
      PEER_A_PORT=18590;
      PEER_B_HOST='127.0.0.2';
      PEER_B_PORT=18591;
      PEER_C_HOST='127.0.0.3';
      PEER_C_PORT=18593;
      CLIENT_HOST='127.0.0.1';
      CLIENT_PORT=18592;
      TURN_USERNAME='rnl';
      TURN_PASSWORD='secret';
      IDLE_TIMEOUT=300;
      REUSE_DELAY=300;
      PAYLOAD:array[0..3] of TRNLUInt8=($de,$ad,$be,$ef);
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    TURNNetwork:TRNLTURNNetwork;
    TURNServer:TRNLTestTURNServer;
    ClientSocket,PeerASocket,PeerBSocket,PeerCSocket:TRNLSocket;
    ClientAddress,PeerAAddress,PeerBAddress,PeerCAddress,TURNAddress,ReceivedAddress:TRNLAddress;
    RelayedHost:TRNLHostAddress;
    Buffer:array[0..2047] of TRNLUInt8;
    StartTime:TRNLTime;
    Index:TRNLSizeInt;
    FirstNumber,DuringDelayNumber,AfterDelayNumber:TRNLUInt16;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  VirtualNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

 function BindPlainSocket(const aAddress:TRNLAddress):TRNLSocket;
 var Address:TRNLAddress;
 begin
  result:=VirtualNetwork.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
  if result<>RNL_SOCKET_NULL then begin
   Address:=aAddress;
   VirtualNetwork.SocketSetOption(result,RNL_SOCKET_OPTION_NONBLOCK,1);
   if not VirtualNetwork.SocketBind(result,@Address,RNL_IPV4) then begin
    VirtualNetwork.SocketDestroy(result);
    result:=RNL_SOCKET_NULL;
   end;
  end;
 end;

 // Keeps the relay network turning, which is what drives its timers, and throws away whatever comes
 // back: none of it is what this test looks at.
 procedure Pump(const aMilliseconds:TRNLInt64);
 var Until_:TRNLTime;
 begin
  Until_:=Instance.Time+aMilliseconds;
  repeat
   TURNNetwork.Receive(ClientSocket,@ReceivedAddress,Buffer,SizeOf(Buffer),RNL_IPV4);
   VirtualNetwork.Receive(PeerASocket,@ReceivedAddress,Buffer,SizeOf(Buffer),RNL_IPV4);
   VirtualNetwork.Receive(PeerBSocket,@ReceivedAddress,Buffer,SizeOf(Buffer),RNL_IPV4);
   VirtualNetwork.Receive(PeerCSocket,@ReceivedAddress,Buffer,SizeOf(Buffer),RNL_IPV4);
   Sleep(1);
  until Instance.Time>=Until_;
 end;

 // The number of the one channel which is currently bound, or zero if there is none
 function CurrentChannelNumber:TRNLUInt16;
 var Index:TRNLSizeInt;
     Allocation:TRNLTURNAllocation;
 begin
  result:=0;
  Allocation:=TURNNetwork.AllocationOf(ClientSocket);
  if assigned(Allocation) then begin
   for Index:=0 to Allocation.CountChannels-1 do begin
    if Allocation.ChannelInUse(Index) and Allocation.ChannelConfirmed(Index) then begin
     result:=Allocation.ChannelNumber(Index);
    end;
   end;
  end;
 end;

begin

 TestBegin('a turn channel is let go of when it goes quiet and its number comes back');
 Watchdog:=TRNLTestWatchdog.Create('turn channel reuse',120000);
 try

  FirstNumber:=0;
  DuringDelayNumber:=0;
  AfterDelayNumber:=0;

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    ClientAddress:=AddressOf(CLIENT_HOST,CLIENT_PORT);
    PeerAAddress:=AddressOf(PEER_A_HOST,PEER_A_PORT);
    PeerBAddress:=AddressOf(PEER_B_HOST,PEER_B_PORT);
    PeerCAddress:=AddressOf(PEER_C_HOST,PEER_C_PORT);
    TURNAddress:=AddressOf(TURN_HOST,TURN_PORT);
    RelayedHost:=AddressOf(RELAYED_HOST,0).Host;

    TURNServer:=TRNLTestTURNServer.Create(Instance,VirtualNetwork,TURN_PORT,
                                          RNL_TEST_TURN_SERVER_CORRECT,
                                          TURNAddress.Host,RelayedHost,
                                          TURN_USERNAME,TURN_PASSWORD);
    try

     PeerASocket:=BindPlainSocket(PeerAAddress);
     PeerBSocket:=BindPlainSocket(PeerBAddress);
     PeerCSocket:=BindPlainSocket(PeerCAddress);
     try

      if not Check((PeerASocket<>RNL_SOCKET_NULL) and
                   (PeerBSocket<>RNL_SOCKET_NULL) and
                   (PeerCSocket<>RNL_SOCKET_NULL),
                   'every peer needs a socket for the relay to have somewhere to forward to') then begin
       exit;
      end;

      TURNNetwork:=TRNLTURNNetwork.Create(Instance,VirtualNetwork,TURNAddress,
                                          TURN_USERNAME,TURN_PASSWORD);
      try

       TURNNetwork.ChannelIdleTimeout:=IDLE_TIMEOUT;
       TURNNetwork.ChannelNumberReuseDelay:=REUSE_DELAY;

       ClientSocket:=TURNNetwork.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
       try

        TURNNetwork.SocketSetOption(ClientSocket,RNL_SOCKET_OPTION_NONBLOCK,1);
        if not Check(TURNNetwork.SocketBind(ClientSocket,@ClientAddress,RNL_IPV4),
                     'binding through the relay has to work') then begin
         exit;
        end;

        if not Check(TURNNetwork.TotalAllocations=1,'and it has to have produced an allocation') then begin
         exit;
        end;

        // First peer: this is what asks for the permission and the channel
        TURNNetwork.Send(ClientSocket,@PeerAAddress,PAYLOAD,SizeOf(PAYLOAD),RNL_IPV4);
        StartTime:=Instance.Time;
        repeat
         Pump(10);
         TURNNetwork.Send(ClientSocket,@PeerAAddress,PAYLOAD,SizeOf(PAYLOAD),RNL_IPV4);
        until (TURNNetwork.TotalBoundChannels>=1) or
              (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=3000);

        FirstNumber:=CurrentChannelNumber;

        if not Check(TURNNetwork.TotalBoundChannels=1,'the first peer has to get a channel') then begin
         exit;
        end;

        CheckAtLeastInt64(FirstNumber,RNL_TURN_CHANNEL_NUMBER_FIRST,
                          'and its number has to be inside the range rfc 8656 reserves for channels');

        // Now nothing is sent at all, so the channel goes quiet and has to be let go of
        StartTime:=Instance.Time;
        repeat
         Pump(10);
        until (TURNNetwork.TotalReleasedChannels>=1) or
              (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=3000);

        if not Check(TURNNetwork.TotalReleasedChannels=1,
                     'a channel which carries nothing has to be let go of rather than refreshed for ever') then begin
         exit;
        end;

        Check(CurrentChannelNumber=0,'and nothing may be left bound afterwards');

        // A peer which asks while the delay is still running must get a fresh number, not the one
        // just given up: a datagram still in flight towards the old peer would otherwise be delivered
        // to this one
        TURNNetwork.Send(ClientSocket,@PeerBAddress,PAYLOAD,SizeOf(PAYLOAD),RNL_IPV4);
        StartTime:=Instance.Time;
        repeat
         Pump(5);
         TURNNetwork.Send(ClientSocket,@PeerBAddress,PAYLOAD,SizeOf(PAYLOAD),RNL_IPV4);
        until (TURNNetwork.TotalBoundChannels>=2) or
              (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=1000);

        DuringDelayNumber:=CurrentChannelNumber;

        CheckEqualsInt64(TURNNetwork.TotalReusedChannelNumbers,0,
                         'the number may not come back before the delay of rfc 8656 section 12 is over');

        Check(DuringDelayNumber<>FirstNumber,
              'so a peer asking during the delay gets a fresh number');

        // Waiting it out, then a third peer has to be given the recycled one
        StartTime:=Instance.Time;
        repeat
         Pump(10);
        until (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=(REUSE_DELAY*2));

        StartTime:=Instance.Time;
        repeat
         TURNNetwork.Send(ClientSocket,@PeerCAddress,PAYLOAD,SizeOf(PAYLOAD),RNL_IPV4);
         Pump(5);
        until (TURNNetwork.TotalReusedChannelNumbers>=1) or
              (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=2000);

        AfterDelayNumber:=0;
        for Index:=0 to TURNNetwork.AllocationOf(ClientSocket).CountChannels-1 do begin
         if TURNNetwork.AllocationOf(ClientSocket).ChannelInUse(Index) and
            TURNNetwork.AllocationOf(ClientSocket).ChannelPeerAddress(Index).Equals(PeerCAddress) then begin
          AfterDelayNumber:=TURNNetwork.AllocationOf(ClientSocket).ChannelNumber(Index);
         end;
        end;

        Info('first channel '+TRNLRawByteString(IntToStr(FirstNumber))+
             ', released '+TRNLRawByteString(IntToStr(TURNNetwork.TotalReleasedChannels))+
             ', during the delay '+TRNLRawByteString(IntToStr(DuringDelayNumber))+
             ', reused '+TRNLRawByteString(IntToStr(TURNNetwork.TotalReusedChannelNumbers))+
             ', after it '+TRNLRawByteString(IntToStr(AfterDelayNumber)));

        CheckEqualsInt64(TURNNetwork.TotalReusedChannelNumbers,1,
                         'once it is over the number has to come back into circulation');

        CheckEqualsInt64(AfterDelayNumber,FirstNumber,
                         'and the peer asking then has to be given that very number rather than a fresh one');

        CheckEqualsInt64(TURNNetwork.TotalChannelNumbersExhausted,0,
                         'with nothing having run out along the way');

       finally
        TURNNetwork.SocketDestroy(ClientSocket);
       end;

      finally
       FreeAndNil(TURNNetwork);
      end;

     finally
      if PeerASocket<>RNL_SOCKET_NULL then begin
       VirtualNetwork.SocketDestroy(PeerASocket);
      end;
      if PeerBSocket<>RNL_SOCKET_NULL then begin
       VirtualNetwork.SocketDestroy(PeerBSocket);
      end;
      if PeerCSocket<>RNL_SOCKET_NULL then begin
       VirtualNetwork.SocketDestroy(PeerCSocket);
      end;
     end;

    finally
     FreeAndNil(TURNServer);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// One bucket per client behind a relay, and a ceiling for the relay
// ---------------------------------------------------------------------------------------

// A bigger shared bucket, which is what a declared relay used to get, does not protect anybody: a
// single client which floods still empties it and everybody else behind that relay is locked out along
// with the attacker. The defence cannot tell them apart, and that was the whole complaint.
//
// It can tell them apart after all, though not by anything they say. A relay hands out one relayed
// address per allocation, so the port is what separates its clients, and the port is assigned by the
// relay rather than by the client. Hence one bucket per relayed port, each held to what a direct
// address is held to.
//
// That alone would have a hole: open allocations in a circle and every one of them brings a fresh
// bucket. So the port buckets sit under a ceiling for the relay address as a whole. Neither level is
// sufficient on its own, which is what this test shows in three parts.
procedure TestRelayClientsGetABucketEachUnderACeiling;
const TURN_HOST='203.0.113.11';
      TURN_PORT=3484;
      RELAYED_HOST='198.51.100.50';
      SERVER_HOST='127.0.0.1';
      SERVER_PORT=18620;
      FIRST_CLIENT_PORT=18621;
      TURN_USERNAME='rnl';
      TURN_PASSWORD='secret';
      COUNT_CLIENTS=3;
      // One request per client and per second, so a client which asks twice is over its own budget
      PER_CLIENT_BURST=1;
      // Room for the three clients but not for a fourth spread over fresh allocations
      CEILING_BURST=3;
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    TURNNetwork:TRNLTURNNetwork;
    TURNServer:TRNLTestTURNServer;
    Server:TRNLHost;
    Clients:array[0..COUNT_CLIENTS-1] of TRNLHost;
    Peers:array[0..COUNT_CLIENTS-1] of TRNLPeer;
    ServerAddress,TURNAddress:TRNLAddress;
    RelayedHost:TRNLHostAddress;
    Event:TRNLHostEvent;
    StartTime:TRNLTime;
    Index,CountConnected:TRNLSizeInt;
    SpammerSocket:TRNLSocket;
    Spammer:TRNLHost;
    LimitedAfterHonestClients,CeilingAfterHonestClients:TRNLUInt64;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  VirtualNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

 procedure Pump(const aMilliseconds:TRNLInt64);
 var Until_:TRNLTime;
     ClientIndex:TRNLSizeInt;
 begin
  Until_:=Instance.Time+aMilliseconds;
  repeat
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    if Event.Type_=RNL_HOST_EVENT_TYPE_PEER_CONNECT then begin
     inc(CountConnected);
    end;
    Event.Free;
   end;
   Event.Free;
   for ClientIndex:=0 to COUNT_CLIENTS-1 do begin
    if assigned(Clients[ClientIndex]) then begin
     while Clients[ClientIndex].Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
      Event.Free;
     end;
     Event.Free;
    end;
   end;
   if assigned(Spammer) then begin
    while Spammer.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
     Event.Free;
    end;
    Event.Free;
   end;
   Sleep(1);
  until Instance.Time>=Until_;
 end;

begin

 TestBegin('every client behind a relay gets a bucket of its own under a ceiling for the relay');
 Watchdog:=TRNLTestWatchdog.Create('relay per client budget',180000);
 try

  CountConnected:=0;
  Spammer:=nil;
  SpammerSocket:=RNL_SOCKET_NULL;
  for Index:=0 to COUNT_CLIENTS-1 do begin
   Clients[Index]:=nil;
   Peers[Index]:=nil;
  end;

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    ServerAddress:=AddressOf(SERVER_HOST,SERVER_PORT);
    TURNAddress:=AddressOf(TURN_HOST,TURN_PORT);
    RelayedHost:=AddressOf(RELAYED_HOST,0).Host;

    TURNServer:=TRNLTestTURNServer.Create(Instance,VirtualNetwork,TURN_PORT,
                                          RNL_TEST_TURN_SERVER_CORRECT,
                                          TURNAddress.Host,RelayedHost,
                                          TURN_USERNAME,TURN_PASSWORD);
    try

     Server:=TRNLHost.Create(Instance,VirtualNetwork);
     try

      Server.Address.Host:=ServerAddress.Host;
      Server.Address.Port:=SERVER_PORT;

      // Periods far longer than the test, so that a budget once spent stays spent and nothing refills
      // behind the assertions
      Server.RateLimiterHostAddressBurst:=PER_CLIENT_BURST;
      Server.RateLimiterHostAddressPeriod:=60000;
      Server.AddRelayHostAddress(RelayedHost);
      Server.RateLimiterRelayAddressBurst:=CEILING_BURST;
      Server.RateLimiterRelayAddressPeriod:=60000;
      Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      TURNNetwork:=TRNLTURNNetwork.Create(Instance,VirtualNetwork,TURNAddress,
                                          TURN_USERNAME,TURN_PASSWORD);
      try

       try

        // Three honest clients behind one relay, each with its own allocation and therefore its own
        // relayed port
        for Index:=0 to COUNT_CLIENTS-1 do begin
         Clients[Index]:=TRNLHost.Create(Instance,TURNNetwork);
         Clients[Index].Address.Host:=AddressOf(SERVER_HOST,0).Host;
         Clients[Index].Address.Port:=FIRST_CLIENT_PORT+Index;
         Clients[Index].Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
        end;

        if not Check(TURNNetwork.TotalAllocations=COUNT_CLIENTS,
                     'every client has to have got an allocation of its own') then begin
         exit;
        end;

        for Index:=0 to COUNT_CLIENTS-1 do begin
         Peers[Index]:=Clients[Index].Connect(ServerAddress);
         if assigned(Peers[Index]) then begin
          Peers[Index].IncRef;
         end;
        end;

        StartTime:=Instance.Time;
        Event.Initialize;
        try
         repeat
          Pump(10);
         until (CountConnected>=COUNT_CLIENTS) or
               (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=5000);
        finally
         Event.Free;
        end;

        LimitedAfterHonestClients:=Server.TotalRateLimitedConnectionRequests;
        CeilingAfterHonestClients:=Server.TotalRelayCeilingRateLimitedConnectionRequests;

        Info('three clients behind one relay: '+TRNLRawByteString(IntToStr(CountConnected))+
             ' connected, '+TRNLRawByteString(IntToStr(LimitedAfterHonestClients))+
             ' request(s) turned away, of those '+
             TRNLRawByteString(IntToStr(CeilingAfterHonestClients))+' by the ceiling');
        Info('relayed requests seen: '+
             TRNLRawByteString(IntToStr(Server.TotalRelayedConnectionRequests)));

        // Part one: a budget of one request each is enough for each of them, because each of them has
        // one. With a single shared budget only the first would have got through.
        CheckEqualsInt64(CountConnected,COUNT_CLIENTS,
                         'a budget of one request each lets all three in, which one shared budget of '+
                         'one could not');

        CheckEqualsInt64(LimitedAfterHonestClients,0,
                         'and none of them is turned away');

        // Part two: a fourth client keeps opening a fresh allocation, so it keeps getting a fresh
        // port and therefore a fresh bucket of its own. Only the ceiling stops that.
        Spammer:=TRNLHost.Create(Instance,TURNNetwork);
        Spammer.Address.Host:=AddressOf(SERVER_HOST,0).Host;
        Spammer.Address.Port:=FIRST_CLIENT_PORT+COUNT_CLIENTS;
        Spammer.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

        StartTime:=Instance.Time;
        repeat
         // A fresh connection attempt every round, each with a salt of its own, which is what a flood
         // looks like from the outside
         Spammer.Connect(ServerAddress);
         Pump(20);
        until (Server.TotalRelayCeilingRateLimitedConnectionRequests>CeilingAfterHonestClients) or
              (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=5000);

        Info('after the spammer: '+
             TRNLRawByteString(IntToStr(Server.TotalRateLimitedConnectionRequests))+
             ' turned away in total, of those '+
             TRNLRawByteString(IntToStr(Server.TotalRelayCeilingRateLimitedConnectionRequests))+
             ' by the ceiling');

        CheckAtLeastInt64(Server.TotalRelayCeilingRateLimitedConnectionRequests,1,
                          'a client which keeps asking has to run into the ceiling, which is what '+
                          'keeps the per port buckets from being a way around the limit');

        // Part three, and the point of having two levels at all: the three which were already in stay
        // in. Their connections are untouched by the ceiling having been reached.
        CheckEqualsInt64(CountConnected,COUNT_CLIENTS,
                         'while the three which were already connected are unaffected by it');

       finally
        for Index:=0 to COUNT_CLIENTS-1 do begin
         if assigned(Peers[Index]) then begin
          Peers[Index].DecRef;
         end;
        end;
        for Index:=0 to COUNT_CLIENTS-1 do begin
         FreeAndNil(Clients[Index]);
        end;
        FreeAndNil(Spammer);
       end;

      finally
       FreeAndNil(TURNNetwork);
      end;

     finally
      FreeAndNil(Server);
     end;

    finally
     FreeAndNil(TURNServer);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// The flooding limit behind a relay
// ---------------------------------------------------------------------------------------

// The per address flooding limit keys on the host address a request arrived from. Behind a relay
// that address is the same for every client of it, so they all share one bucket - and two things go
// wrong at once: a single connection spammer locks out every other client of that relay, and the
// defence can no longer tell an attacker from a neighbor.
//
// There is no honest way to tell them apart, and pretending otherwise would be worse: the salt in
// the request is attacker controlled, so keying on it would make the limit bypassable altogether.
// What is left is to say so out loud - a declared relay address gets a bucket of its own, sized for
// many clients rather than for one.
//
// The construction is two clients behind one relay against one server, run twice with nothing
// different but that declaration. Both times the relay hands out two allocations on the same host
// with different ports, which is exactly what makes them share a bucket.
procedure TestRelayAddressGetsItsOwnFloodingBudget;
const TURN_HOST='203.0.113.6';
      TURN_PORT=3479;
      RELAYED_HOST='198.51.100.30';
      SERVER_HOST='127.0.0.1';
      SERVER_PORT=18570;
      FIRST_CLIENT_PORT=18571;
      TURN_USERNAME='rnl';
      TURN_PASSWORD='secret';
var Watchdog:TRNLTestWatchdog;
    CountWithoutDeclaration,CountWithDeclaration:TRNLSizeInt;
    LimitedWithout,LimitedWith:TRNLUInt64;

 procedure Run(const aDeclareRelay:boolean;
               out aCountConnected:TRNLSizeInt;
               out aCountRateLimited:TRNLUInt64);
 var Instance:TRNLInstance;
     VirtualNetwork:TRNLVirtualNetwork;
     TURNNetwork:TRNLTURNNetwork;
     TURNServer:TRNLTestTURNServer;
     Server:TRNLHost;
     Clients:array[0..1] of TRNLHost;
     Peers:array[0..1] of TRNLPeer;
     ServerAddress,TURNAddress:TRNLAddress;
     RelayedHost:TRNLHostAddress;
     Event:TRNLHostEvent;
     StartTime:TRNLTime;
     Index:TRNLSizeInt;

  function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
  begin
   FillChar(result,SizeOf(TRNLAddress),#0);
   VirtualNetwork.AddressSetHost(result,aHost);
   result.Port:=aPort;
  end;

 begin

  aCountConnected:=0;
  aCountRateLimited:=0;

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    ServerAddress:=AddressOf(SERVER_HOST,SERVER_PORT);
    TURNAddress:=AddressOf(TURN_HOST,TURN_PORT);
    RelayedHost:=AddressOf(RELAYED_HOST,0).Host;

    TURNServer:=TRNLTestTURNServer.Create(Instance,VirtualNetwork,TURN_PORT,
                                          RNL_TEST_TURN_SERVER_CORRECT,
                                          TURNAddress.Host,RelayedHost,
                                          TURN_USERNAME,TURN_PASSWORD);
    try

     Server:=TRNLHost.Create(Instance,VirtualNetwork);
     try

      Server.Address.Host:=ServerAddress.Host;
      Server.Address.Port:=SERVER_PORT;

      // One single attempt per address and a period which outlasts the test, so that a budget once
      // spent stays spent and the second client has nothing left to spend
      Server.RateLimiterHostAddressBurst:=1;
      Server.RateLimiterHostAddressPeriod:=60000;

      if aDeclareRelay then begin
       Server.AddRelayHostAddress(RelayedHost);
       Server.RateLimiterRelayAddressBurst:=200;
       Server.RateLimiterRelayAddressPeriod:=60000;
      end;

      Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      TURNNetwork:=TRNLTURNNetwork.Create(Instance,VirtualNetwork,TURNAddress,
                                          TURN_USERNAME,TURN_PASSWORD);
      try

       Clients[0]:=nil;
       Clients[1]:=nil;
       Peers[0]:=nil;
       Peers[1]:=nil;
       try

        // Two clients on the same relay, so two allocations on the same host with different ports
        for Index:=0 to 1 do begin
         Clients[Index]:=TRNLHost.Create(Instance,TURNNetwork);
         Clients[Index].Address.Host:=AddressOf(SERVER_HOST,0).Host;
         Clients[Index].Address.Port:=FIRST_CLIENT_PORT+Index;
         Clients[Index].Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
        end;

        if not Check(TURNNetwork.TotalAllocations=2,
                     'both clients have to have got an allocation of their own') then begin
         exit;
        end;

        for Index:=0 to 1 do begin
         Peers[Index]:=Clients[Index].Connect(ServerAddress);
         if assigned(Peers[Index]) then begin
          Peers[Index].IncRef;
         end;
        end;

        StartTime:=Instance.Time;
        Event.Initialize;
        try
         repeat
          while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
           if Event.Type_=RNL_HOST_EVENT_TYPE_PEER_CONNECT then begin
            inc(aCountConnected);
           end;
           Event.Free;
          end;
          Event.Free;
          for Index:=0 to 1 do begin
           while Clients[Index].Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
            Event.Free;
           end;
           Event.Free;
          end;
          Sleep(1);
         until (aCountConnected>=2) or
               (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=5000);
        finally
         Event.Free;
        end;

        aCountRateLimited:=Server.TotalRateLimitedConnectionRequests;

       finally
        for Index:=0 to 1 do begin
         if assigned(Peers[Index]) then begin
          Peers[Index].DecRef;
         end;
        end;
        for Index:=0 to 1 do begin
         FreeAndNil(Clients[Index]);
        end;
       end;

      finally
       FreeAndNil(TURNNetwork);
      end;

     finally
      FreeAndNil(Server);
     end;

    finally
     FreeAndNil(TURNServer);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 end;

begin

 TestBegin('a declared relay address gets a flooding budget of its own');
 Watchdog:=TRNLTestWatchdog.Create('relay flooding budget',180000);
 try

  Run(false,CountWithoutDeclaration,LimitedWithout);
  Run(true,CountWithDeclaration,LimitedWith);

  Info('without the declaration: '+TRNLRawByteString(IntToStr(CountWithoutDeclaration))+
       ' of 2 clients connected, '+TRNLRawByteString(IntToStr(LimitedWithout))+
       ' request(s) turned away as flooding');
  Info('with it: '+TRNLRawByteString(IntToStr(CountWithDeclaration))+
       ' of 2 clients connected, '+TRNLRawByteString(IntToStr(LimitedWith))+
       ' request(s) turned away');

  // The collapse itself: one budget for one address, two clients behind it, so one of them is left
  // outside through no fault of its own
  CheckEqualsInt64(CountWithoutDeclaration,1,
                   'sharing one budget has to leave exactly one of the two clients outside');

  CheckAtLeastInt64(LimitedWithout,1,
                    'and the other one has to have been turned away as flooding');

  CheckEqualsInt64(CountWithDeclaration,2,
                   'while a budget of its own lets both of them in');

  CheckEqualsInt64(LimitedWith,0,
                   'with nothing turned away at all');

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Reaching the relay over a stream
// ---------------------------------------------------------------------------------------

// A relay exists for the case a direct path cannot be had. The worst of those cases is a network which
// lets no UDP out at all - and against that, a relay reached over UDP is no help whatsoever. RFC 8656
// section 3.1 therefore lets the path between client and relay be a stream, while the relayed side
// stays UDP.
//
// Over a stream a datagram is no longer a datagram. It becomes a frame in a byte stream that may
// arrive in pieces, or two at a time, so it needs a length to be read back by - which is why RFC 8656
// section 12.5 pads a ChannelData frame to four bytes over a stream where it does not over a datagram.
// Getting that padding wrong does not lose one frame, it puts the stream out of step and loses
// everything after it, which is what makes it worth a test of its own.
//
// Run against real loopback sockets rather than against TRNLVirtualNetwork, because that one has no
// streams at all: its SocketListen returns false and its SocketAccept returns nothing. Testing this
// would mean building TCP into it first; a real socket pair is both cheaper and a better test, since
// it is a real stack doing the segmenting.
procedure TestRelayReachedOverAStream;
const LOOPBACK='127.0.0.1';
      TURN_UDP_PORT=34780;
      TURN_TCP_PORT=34781;
      RELAYED_PORT_BASE=34790;
      SERVER_PORT=34800;
      CLIENT_PORT=34801;
      TURN_USERNAME='rnl';
      TURN_PASSWORD='secret';
      MESSAGE_COUNT=8;
      // Long enough that a stream which segments awkwardly needs more than one read per message
      MESSAGE_PADDING=900;
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    RealNetwork:TRNLRealNetwork;
    TURNNetwork:TRNLTURNNetwork;
    TURNServer:TRNLTestTURNServer;
    Server,Client:TRNLHost;
    ServerAddress,TURNAddress,SeenAtServer:TRNLAddress;
    RelayedHost:TRNLHostAddress;
    Peer:TRNLPeer;
    Event:TRNLHostEvent;
    StartTime:TRNLTime;
    Index,CountServerReceived,CountClientReceived:TRNLSizeInt;
    Connected:boolean;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  RealNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

 procedure Pump(const aMilliseconds:TRNLInt64);
 var Until_:TRNLTime;
 begin
  Until_:=Instance.Time+aMilliseconds;
  repeat
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_CONNECT:begin
      SeenAtServer:=Event.Peer.Address^;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      inc(CountServerReceived);
      if assigned(Event.Peer) and (Event.Peer.CountChannels>0) then begin
       Event.Peer.Channels[0].SendMessageRawByteString('pong');
      end;
     end;
     else begin
     end;
    end;
    Event.Free;
   end;
   Event.Free;
   while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
      Connected:=true;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      inc(CountClientReceived);
     end;
     else begin
     end;
    end;
    Event.Free;
   end;
   Event.Free;
   Sleep(1);
  until Instance.Time>=Until_;
 end;

begin

 TestBegin('a relay reached over a stream carries a connection');
 Watchdog:=TRNLTestWatchdog.Create('turn over tcp',180000);
 try

  Connected:=false;
  CountServerReceived:=0;
  CountClientReceived:=0;
  FillChar(SeenAtServer,SizeOf(TRNLAddress),#0);

  Instance:=TRNLInstance.Create;
  try
   RealNetwork:=TRNLRealNetwork.Create(Instance);
   try

    ServerAddress:=AddressOf(LOOPBACK,SERVER_PORT);
    TURNAddress:=AddressOf(LOOPBACK,TURN_TCP_PORT);
    RelayedHost:=AddressOf(LOOPBACK,0).Host;

    // Everything on loopback, so the relayed address is loopback as well. That is fine: what makes
    // this a relay is that the peer aims at a different port which forwards, not a different machine.
    TURNServer:=TRNLTestTURNServer.Create(Instance,RealNetwork,TURN_UDP_PORT,
                                          RNL_TEST_TURN_SERVER_CORRECT,
                                          RelayedHost,RelayedHost,
                                          TURN_USERNAME,TURN_PASSWORD,'rnl.test',
                                          TURN_TCP_PORT);
    try

     Server:=TRNLHost.Create(Instance,RealNetwork);
     try

      Server.Address.Host:=ServerAddress.Host;
      Server.Address.Port:=SERVER_PORT;
      Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      TURNNetwork:=TRNLTURNNetwork.Create(Instance,RealNetwork,TURNAddress,
                                          TURN_USERNAME,TURN_PASSWORD);
      try

       // The one thing under test, and it has to be set before the host binds: that is when the
       // allocation is made and therefore when the stream is opened
       TURNNetwork.Transport:=RNL_TURN_TRANSPORT_KIND_TCP;

       Client:=TRNLHost.Create(Instance,TURNNetwork);
       try

        Client.Address.Host:=AddressOf(LOOPBACK,0).Host;
        Client.Address.Port:=CLIENT_PORT;
        Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

        if not Check(TURNNetwork.TotalAllocations=1,
                     'the allocation has to have been made over the stream') then begin
         Info('failed allocations: '+TRNLRawByteString(IntToStr(TURNNetwork.TotalFailedAllocations))+
              ', last rejection '+TRNLRawByteString(IntToStr(TURNNetwork.LastFailedAllocationErrorCode)));
         exit;
        end;

        Peer:=Client.Connect(ServerAddress);
        if not Check(assigned(Peer),'the client can start a connection attempt') then begin
         exit;
        end;
        Peer.IncRef;
        try

         StartTime:=Instance.Time;
         Event.Initialize;
         try
          repeat
           Pump(10);
          until Connected or (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=8000);

          if Connected and (Peer.CountChannels>0) then begin
           for Index:=1 to MESSAGE_COUNT do begin
            Peer.Channels[0].SendMessageRawByteString(TestMessageText(Index,MESSAGE_PADDING));
           end;
          end;

          StartTime:=Instance.Time;
          repeat
           Pump(10);
          until ((CountServerReceived>=MESSAGE_COUNT) and (CountClientReceived>=MESSAGE_COUNT)) or
                (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=8000);
         finally
          Event.Free;
         end;

        finally
         Peer.DecRef;
        end;

        Info('connected '+TRNLRawByteString(BoolToStr(Connected,true))+
             ', server saw the client at '+TRNLRawByteString(SeenAtServer.ToString)+
             ' and got '+TRNLRawByteString(IntToStr(CountServerReceived))+
             ' of '+TRNLRawByteString(IntToStr(MESSAGE_COUNT))+
             ' message(s), client got '+TRNLRawByteString(IntToStr(CountClientReceived))+' back');
        Info('indications '+TRNLRawByteString(IntToStr(TURNNetwork.TotalSendIndications))+
             ', channels bound '+TRNLRawByteString(IntToStr(TURNNetwork.TotalBoundChannels))+
             ', channel data out '+TRNLRawByteString(IntToStr(TURNNetwork.TotalChannelDataSent))+
             ', in '+TRNLRawByteString(IntToStr(TURNNetwork.TotalChannelDataReceived))+
             ', dropped '+TRNLRawByteString(IntToStr(TURNNetwork.TotalDroppedFromServer)));
        Info('the relay forwarded '+
             TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_FORWARDED_TO_PEER)))+
             ' towards the peer and '+
             TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_FORWARDED_TO_CLIENT)))+
             ' back, rejected '+
             TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_REJECTED_FOR_NO_PERMISSION)))+
             ' for want of a permission, channel data from the client '+
             TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_CHANNEL_DATA_FROM_CLIENT))));

        Check(Connected,'the connection has to come up over the stream');

        // Messages of nine hundred bytes and a channel header of four: if the padding were wrong the
        // stream would go out of step here and nothing after the first message would arrive
        CheckAtLeastInt64(CountServerReceived,MESSAGE_COUNT,
                          'and every message has to arrive, which is what shows the framing holds '+
                          'across a stream that segments where it likes');

        CheckAtLeastInt64(CountClientReceived,MESSAGE_COUNT,
                          'and every answer has to find its way back the same way');

        CheckEqualsInt64(TURNNetwork.TotalDroppedFromServer,0,
                         'with nothing thrown away for a length that did not add up');

        // The whole point: the server is talking to the relay, not to the client
        Check(SeenAtServer.Port<>CLIENT_PORT,
              'and the server has to see the client at the relayed address rather than at its own');

       finally
        FreeAndNil(Client);
       end;

      finally
       FreeAndNil(TURNNetwork);
      end;

     finally
      FreeAndNil(Server);
     end;

    finally
     FreeAndNil(TURNServer);
    end;

   finally
    FreeAndNil(RealNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Reaching the relay through a record layer
// ---------------------------------------------------------------------------------------

// Everything the DTLS client can be shown against the stubs it has already been shown, down to a
// forged Finished. What none of that touches is the join: whether TRNLTURNNetwork, given a
// transport of DTLS, actually puts its STUN through the record layer and gets a connection out of
// it - allocation, permission, channel bind and every datagram after them.
//
// So this one runs the real thing. A terminator sits in front of the ordinary TURN stub, which is
// how a deployment is built anyway: the relay speaks plain STUN and something ahead of it does the
// record layer. TRNLTestTURNServer is not touched at all and does not know it is behind one.
//
// Nothing whatsoever reaches the relay except through the record layer, so a message arriving at
// the far end is the handshake having finished and the protection being right in both directions.
// The address the server ends up seeing is the relayed one, which nothing but the relay hands out.
//
// Three passes: the two versions, which share the transport and nothing else, and then the same
// thing again with a fingerprint that belongs to another certificate. The last one is what makes
// the first two mean something - it is the same construction end to end, with one pinned value
// changed, and it has to end without an allocation.
//
// Run against real loopback sockets, since the terminator is a thread with two sockets of its own.
procedure TestRelayReachedOverDTLS;
const LOOPBACK='127.0.0.1';
      MESSAGE_COUNT=8;
      CASE_DTLS12=0;
      CASE_DTLS13=1;
      CASE_WRONG_FINGERPRINT=2;
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    RealNetwork:TRNLRealNetwork;
    TURNNetwork:TRNLTURNNetwork;
    TURNServer:TRNLTestTURNServer;
    Relay:TRNLTestDTLSRelay;
    Server,Client:TRNLHost;
    ServerAddress,TURNAddress,TerminatorAddress,SeenAtServer:TRNLAddress;
    RelayedHost:TRNLHostAddress;
    Verification:TRNLDTLSVerification;
    Fingerprint:TRNLDTLSVerification.TFingerprint;
    Peer:TRNLPeer;
    Event:TRNLHostEvent;
    StartTime:TRNLTime;
    Index,CountServerReceived,CountClientReceived:TRNLSizeInt;
    Connected:boolean;
    Version:TRNLTURNDTLSVersion;
    BasePort:TRNLUInt16;
    Case_:TRNLSizeInt;
    CaseName:TRNLRawByteString;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  RealNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

 procedure Pump(const aMilliseconds:TRNLInt64);
 var Until_:TRNLTime;
 begin
  Until_:=Instance.Time+aMilliseconds;
  repeat
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_CONNECT:begin
      SeenAtServer:=Event.Peer.Address^;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      inc(CountServerReceived);
      if assigned(Event.Peer) and (Event.Peer.CountChannels>0) then begin
       Event.Peer.Channels[0].SendMessageRawByteString('pong');
      end;
     end;
     else begin
     end;
    end;
    Event.Free;
   end;
   Event.Free;
   while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
      Connected:=true;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      inc(CountClientReceived);
     end;
     else begin
     end;
    end;
    Event.Free;
   end;
   Event.Free;
   Sleep(1);
  until Instance.Time>=Until_;
 end;

begin

 TestBegin('a relay reached through a record layer carries a connection');
 Watchdog:=TRNLTestWatchdog.Create('turn over dtls',300000);
 try

  for Case_:=CASE_DTLS12 to CASE_WRONG_FINGERPRINT do begin

   case Case_ of
    CASE_DTLS13:begin
     Version:=RNL_TURN_DTLS_VERSION_1_3;
     BasePort:=34840;
     CaseName:='DTLS 1.3';
    end;
    CASE_WRONG_FINGERPRINT:begin
     Version:=RNL_TURN_DTLS_VERSION_1_2;
     BasePort:=34860;
     CaseName:='DTLS 1.2 pinned to another certificate';
    end;
    else begin
     Version:=RNL_TURN_DTLS_VERSION_1_2;
     BasePort:=34820;
     CaseName:='DTLS 1.2';
    end;
   end;

   Connected:=false;
   CountServerReceived:=0;
   CountClientReceived:=0;
   FillChar(SeenAtServer,SizeOf(TRNLAddress),#0);

   Instance:=TRNLInstance.Create;
   try
    RealNetwork:=TRNLRealNetwork.Create(Instance);
    try

     ServerAddress:=AddressOf(LOOPBACK,BasePort+4);
     TURNAddress:=AddressOf(LOOPBACK,BasePort);
     TerminatorAddress:=AddressOf(LOOPBACK,BasePort+1);
     RelayedHost:=AddressOf(LOOPBACK,0).Host;

     TURNServer:=TRNLTestTURNServer.Create(Instance,RealNetwork,BasePort,
                                           RNL_TEST_TURN_SERVER_CORRECT,
                                           RelayedHost,RelayedHost,
                                           'rnl','secret','rnl.test');
     try

      Relay:=TRNLTestDTLSRelay.Create(Instance,RealNetwork,LOOPBACK,BasePort+1,
                                      TURNAddress,RNL_IPV4,Version);
      try

       Server:=TRNLHost.Create(Instance,RealNetwork);
       try

        Server.Address.Host:=ServerAddress.Host;
        Server.Address.Port:=ServerAddress.Port;
        Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

        // The client aims at the terminator, not at the relay behind it
        TURNNetwork:=TRNLTURNNetwork.Create(Instance,RealNetwork,TerminatorAddress,
                                            'rnl','secret');
        try

         TURNNetwork.Transport:=RNL_TURN_TRANSPORT_KIND_DTLS;
         TURNNetwork.DTLSVersion:=Version;

         // Pinned rather than a chain, which is the case a relay of one's own is: there is no
         // certificate authority to appeal to and the stub's leaf is a self made one
         if Case_=CASE_WRONG_FINGERPRINT then begin
          // A real certificate, and one this very suite signs with - just not the one the
          // terminator presents. Pinning the wrong thing has to look exactly like pinning
          // something that does not exist.
          TRNLDTLSVerification.ComputeFingerprint(Fingerprint,
                                                  TRNLTestCertificates.Intermediate[0],
                                                  SizeOf(TRNLTestCertificates.Intermediate));
         end else begin
          TRNLDTLSVerification.ComputeFingerprint(Fingerprint,
                                                  TRNLTestCertificates.Leaf[0],
                                                  SizeOf(TRNLTestCertificates.Leaf));
         end;
         Verification.InitializeFingerprints;
         Verification.AddFingerprint(Fingerprint);
         TURNNetwork.DTLSVerification:=Verification;

         Client:=TRNLHost.Create(Instance,TURNNetwork);
         try

          Client.Address.Host:=AddressOf(LOOPBACK,0).Host;
          Client.Address.Port:=BasePort+5;
          Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

          if Case_=CASE_WRONG_FINGERPRINT then begin

           Info(CaseName+': allocations '+
                TRNLRawByteString(IntToStr(TURNNetwork.TotalAllocations))+
                ', handshakes given up on '+
                TRNLRawByteString(IntToStr(TURNNetwork.TotalFailedDTLSHandshakes))+
                ', the terminator passed '+
                TRNLRawByteString(IntToStr(Relay.CountForwarded))+' datagram(s) on');

           CheckEqualsInt64(TURNNetwork.TotalAllocations,0,
                            'a relay whose certificate is not the pinned one gets no allocation');

           CheckEqualsInt64(TURNNetwork.TotalFailedDTLSHandshakes,1,
                            'and the handshake, not the allocation, is what was given up on');

           // The record layer never reached the point of carrying anything, so the relay behind
           // the terminator saw nothing at all - which is the difference between a relay that
           // said no and one that was never spoken to
           CheckEqualsInt64(Relay.CountForwarded,0,
                            'and the relay behind it never saw a single datagram');

          end else begin

           if not Check(TURNNetwork.TotalAllocations=1,
                        'the allocation has to have been made through the record layer, '+
                        CaseName) then begin
            Info('the terminator saw '+
                 TRNLRawByteString(IntToStr(Relay.CountClientDatagrams))+
                 ' datagram(s) from the client, sent '+
                 TRNLRawByteString(IntToStr(Relay.CountSentToClient))+
                 ' back and passed '+
                 TRNLRawByteString(IntToStr(Relay.CountForwarded))+' on');
            Info('failed handshakes: '+
                 TRNLRawByteString(IntToStr(TURNNetwork.TotalFailedDTLSHandshakes))+
                 ', failed allocations '+
                 TRNLRawByteString(IntToStr(TURNNetwork.TotalFailedAllocations)));
            exit;
           end;

           Peer:=Client.Connect(ServerAddress);
           if not Check(assigned(Peer),'the client can start a connection attempt') then begin
            exit;
           end;
           Peer.IncRef;
           try

            StartTime:=Instance.Time;
            Event.Initialize;
            try
             repeat
              Pump(10);
             until Connected or (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=8000);

             if Connected and (Peer.CountChannels>0) then begin
              for Index:=1 to MESSAGE_COUNT do begin
               Peer.Channels[0].SendMessageRawByteString(TestMessageText(Index,64));
              end;
             end;

             StartTime:=Instance.Time;
             repeat
              Pump(10);
             until ((CountServerReceived>=MESSAGE_COUNT) and
                    (CountClientReceived>=MESSAGE_COUNT)) or
                   (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=8000);
            finally
             Event.Free;
            end;

           finally
            Peer.DecRef;
           end;

           Info(CaseName+': the terminator passed '+
                TRNLRawByteString(IntToStr(Relay.CountForwarded))+
                ' datagram(s) on, handshakes given up on '+
                TRNLRawByteString(IntToStr(TURNNetwork.TotalFailedDTLSHandshakes))+
                ', the server saw the client at '+
                TRNLRawByteString(SeenAtServer.ToString)+
                ' and got '+TRNLRawByteString(IntToStr(CountServerReceived))+
                ' of '+TRNLRawByteString(IntToStr(MESSAGE_COUNT))+
                ' message(s), client got '+
                TRNLRawByteString(IntToStr(CountClientReceived))+' back');

           Check(Connected,'the connection has to come up through the record layer, '+CaseName);

           CheckAtLeastInt64(CountServerReceived,MESSAGE_COUNT,
                             'and every message has to arrive, '+CaseName);

           CheckAtLeastInt64(CountClientReceived,MESSAGE_COUNT,
                             'and every answer has to find its way back, '+CaseName);

           Check((SeenAtServer.Port<>0) and (SeenAtServer.Port<>Client.Address.Port),
                 'and the server has to see the client at the relayed address rather than at '+
                 'its own, '+CaseName);

          end;

         finally
          FreeAndNil(Client);
         end;

        finally
         FreeAndNil(TURNNetwork);
        end;

       finally
        FreeAndNil(Server);
       end;

      finally
       FreeAndNil(Relay);
      end;

     finally
      FreeAndNil(TURNServer);
     end;

    finally
     FreeAndNil(RealNetwork);
    end;
   finally
    FreeAndNil(Instance);
   end;

  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// A connection over a relay
// ---------------------------------------------------------------------------------------

// The relay is the answer to the case punching cannot beat, so what has to be shown is not that the
// messages arrive but that they arrive *through* it. The construction makes that unambiguous: the
// server is on the bare virtual network, the client sits behind TRNLTURNNetwork, and the address the
// server ends up seeing the client at is the one the relay handed out, not the one the client is
// bound to. Nothing gets there directly.
//
// Four servers, four behaviors. The correct one carries a connection; the one with the stale nonce
// carries it too, after the retry; the one wanting SHA-256 carries it with the newer integrity
// method; and the one refusing to allocate has to leave the client with a working socket and no
// relay rather than with a broken one.
procedure TestConnectionOverATURNRelay;
const TURN_HOST='203.0.113.5';
      TURN_PORT=3478;
      RELAYED_HOST='198.51.100.20';
      SERVER_HOST='127.0.0.1';
      SERVER_PORT=18560;
      CLIENT_HOST='127.0.0.1';
      CLIENT_PORT=18561;
      TURN_USERNAME='rnl';
      TURN_PASSWORD='secret';
      MESSAGE_COUNT=4;
var Watchdog:TRNLTestWatchdog;

 procedure RunAgainst(const aBehavior:TRNLTestTURNServerBehavior;
                      const aWhat:TRNLRawByteString;
                      const aExpectRelay:boolean;
                      const aFamilyPolicy:TRNLTURNAddressFamilyPolicy=RNL_TURN_ADDRESS_FAMILY_POLICY_FROM_SOCKET;
                      const aExpectedFamilyRequests:TRNLSizeInt=0;
                      const aExpectedRejection:TRNLUInt32=486);
 var Instance:TRNLInstance;
     VirtualNetwork:TRNLVirtualNetwork;
     TURNNetwork:TRNLTURNNetwork;
     TURNServer:TRNLTestTURNServer;
     Server,Client:TRNLHost;
     ServerAddress,ClientAddress,TURNAddress,RelayedAddress,SeenClientAddress:TRNLAddress;
     RelayedHost:TRNLHostAddress;
     Peer:TRNLPeer;
     Event:TRNLHostEvent;
     StartTime:TRNLTime;
     Index:TRNLSizeInt;
     Connected,HasRelayedCandidate:boolean;
     CountServerReceived,CountClientReceived,CountServerConnects:TRNLSizeInt;
     ServerPeer:TRNLPeer;
     Candidates:TRNLCandidates;

  function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
  begin
   FillChar(result,SizeOf(TRNLAddress),#0);
   VirtualNetwork.AddressSetHost(result,aHost);
   result.Port:=aPort;
  end;

  procedure PumpServer;
  begin
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_CONNECT:begin
      inc(CountServerConnects);
      SeenClientAddress:=Event.Peer.Address^;
      ServerPeer:=Event.Peer;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      inc(CountServerReceived);
      // Answered straight away, so the way back through the relay is exercised as well
      if assigned(Event.Peer) and (Event.Peer.CountChannels>0) then begin
       Event.Peer.Channels[0].SendMessageRawByteString('pong');
      end;
     end;
     else begin
     end;
    end;
    Event.Free;
   end;
   Event.Free;
  end;

  procedure PumpClient;
  begin
   while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
      Connected:=true;
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      inc(CountClientReceived);
     end;
     else begin
     end;
    end;
    Event.Free;
   end;
   Event.Free;
  end;

 begin

  Connected:=false;
  CountServerReceived:=0;
  CountClientReceived:=0;
  CountServerConnects:=0;
  ServerPeer:=nil;
  Candidates:=nil;
  HasRelayedCandidate:=false;
  FillChar(SeenClientAddress,SizeOf(TRNLAddress),#0);
  FillChar(RelayedAddress,SizeOf(TRNLAddress),#0);

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    ServerAddress:=AddressOf(SERVER_HOST,SERVER_PORT);
    ClientAddress:=AddressOf(CLIENT_HOST,CLIENT_PORT);
    TURNAddress:=AddressOf(TURN_HOST,TURN_PORT);
    RelayedHost:=AddressOf(RELAYED_HOST,0).Host;

    TURNServer:=TRNLTestTURNServer.Create(Instance,VirtualNetwork,TURN_PORT,aBehavior,
                                          TURNAddress.Host,RelayedHost,
                                          TURN_USERNAME,TURN_PASSWORD);
    try

     Server:=TRNLHost.Create(Instance,VirtualNetwork);
     try

      Server.Address.Host:=ServerAddress.Host;
      Server.Address.Port:=SERVER_PORT;
      Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      TURNNetwork:=TRNLTURNNetwork.Create(Instance,VirtualNetwork,TURNAddress,
                                          TURN_USERNAME,TURN_PASSWORD);
      try

       TURNNetwork.RequestedAddressFamily:=aFamilyPolicy;

       Client:=TRNLHost.Create(Instance,TURNNetwork);
       try

        Client.Address.Host:=ClientAddress.Host;
        Client.Address.Port:=CLIENT_PORT;
        // The allocation happens inside this call, which is why it is the one that may take a moment
        Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

        if aExpectRelay then begin
         if not Check(TURNNetwork.TotalAllocations=1,
                      aWhat+': the relay has to have handed out exactly one allocation') then begin
          exit;
         end;
        end else begin
         Check(TURNNetwork.TotalFailedAllocations=1,
               aWhat+': the allocation has to have failed');
         Check(TURNNetwork.TotalAllocations=0,
               aWhat+': and none may have been recorded');
         Info(aWhat+': rejected with '+
              TRNLRawByteString(IntToStr(TURNNetwork.LastFailedAllocationErrorCode)));
         CheckEqualsInt64(TURNNetwork.LastFailedAllocationErrorCode,aExpectedRejection,
                          aWhat+': and the reason has to be recorded rather than only the failure');
        end;

        // REQUESTED-ADDRESS-FAMILY is comprehension required, so a server which does not know the
        // extension answers 420. Sending it where the server default already matches would therefore
        // break relays for nothing, which is why the default policy keeps quiet for an IPv4 socket.
        CheckEqualsInt64(TURNServer.Count(RNL_TEST_TURN_COUNT_REQUESTED_ADDRESS_FAMILY),
                         aExpectedFamilyRequests,
                         aWhat+': the address family may only be named where it is needed');

        // Right after Start and before anything is serviced, which is where GatherCandidates
        // belongs. Without STUN servers it touches no network at all, it only asks the sockets
        // and the relay in front of them what they are reachable at.
        Client.GatherCandidates([],Candidates,100);
        for Index:=0 to length(Candidates)-1 do begin
         if Candidates[Index].Kind=RNL_CANDIDATE_KIND_RELAYED then begin
          HasRelayedCandidate:=true;
          RelayedAddress:=Candidates[Index].Address;
         end;
        end;

        Peer:=Client.Connect(ServerAddress);
        if not Check(assigned(Peer),aWhat+': the client can start a connection attempt') then begin
         exit;
        end;
        Peer.IncRef;
        try

         StartTime:=Instance.Time;
         Event.Initialize;
         try
          repeat
           PumpServer;
           PumpClient;
           Sleep(1);
          until (Connected and (CountClientReceived>=MESSAGE_COUNT)) or
                (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=6000);

          if Connected and assigned(Peer) and (Peer.CountChannels>0) then begin
           for Index:=1 to MESSAGE_COUNT do begin
            Peer.Channels[0].SendMessageRawByteString('ping');
           end;
          end;

          StartTime:=Instance.Time;
          repeat
           PumpServer;
           PumpClient;
           Sleep(1);
          until (CountClientReceived>=MESSAGE_COUNT) or
                (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=6000);
         finally
          Event.Free;
         end;

        finally
         Peer.DecRef;
        end;

        Info(aWhat+': connected '+TRNLRawByteString(BoolToStr(Connected,true))+
             ', server saw '+TRNLRawByteString(IntToStr(CountServerReceived))+
             ' message(s), client got '+TRNLRawByteString(IntToStr(CountClientReceived))+' back');

        Check(Connected,aWhat+': the connection has to come up');

        CheckAtLeastInt64(CountServerReceived,MESSAGE_COUNT,
                          aWhat+': and every message has to reach the server');

        CheckAtLeastInt64(CountClientReceived,MESSAGE_COUNT,
                          aWhat+': and every answer has to find its way back');

        if aExpectRelay then begin

         // The relayed address is reached through the candidate machinery of stage E rather than
         // through the relay directly, which is how an application would get at it
         if not Check(HasRelayedCandidate,
                      aWhat+': gathering candidates has to turn up a relayed one') then begin
          exit;
         end;

         Info(aWhat+': relayed address '+TRNLRawByteString(RelayedAddress.ToString)+
              ', server saw the client at '+TRNLRawByteString(SeenClientAddress.ToString));

         // The whole point: what the server talks to is the relay, not the client
         Check(SeenClientAddress.Equals(RelayedAddress),
               aWhat+': the server has to see the client at the address the relay handed out, '+
               'which is what makes this a relayed connection and not a direct one');

         Check(not SeenClientAddress.Equals(ClientAddress),
               aWhat+': and not at the one the client is bound to');

         Info(aWhat+': indications '+TRNLRawByteString(IntToStr(TURNNetwork.TotalSendIndications))+
              ', channels bound '+TRNLRawByteString(IntToStr(TURNNetwork.TotalBoundChannels))+
              ', channel data out '+TRNLRawByteString(IntToStr(TURNNetwork.TotalChannelDataSent))+
              ', in '+TRNLRawByteString(IntToStr(TURNNetwork.TotalChannelDataReceived))+
              ', stale nonces '+TRNLRawByteString(IntToStr(TURNNetwork.TotalStaleNonces)));

         Info(aWhat+': the relay saw '+
              TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_ALLOCATE_REQUESTS)))+
              ' allocate, '+
              TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_CREATE_PERMISSION_REQUESTS)))+
              ' permission and '+
              TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_CHANNEL_BIND_REQUESTS)))+
              ' channel bind request(s), forwarded '+
              TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_FORWARDED_TO_PEER)))+
              ' towards the peer and '+
              TRNLRawByteString(IntToStr(TURNServer.Count(RNL_TEST_TURN_COUNT_FORWARDED_TO_CLIENT)))+
              ' back');

         // Two allocate requests, because the first one goes out bare in order to be told the realm
         CheckAtLeastInt64(TURNServer.Count(RNL_TEST_TURN_COUNT_ALLOCATE_REQUESTS),2,
                           aWhat+': the first allocate is expected to be rejected for its realm');

         CheckAtLeastInt64(TURNServer.Count(RNL_TEST_TURN_COUNT_CREATE_PERMISSION_REQUESTS),1,
                           aWhat+': a permission has to have been asked for');

         CheckEqualsInt64(TURNServer.Count(RNL_TEST_TURN_COUNT_REJECTED_FOR_NO_PERMISSION),0,
                          aWhat+': and nothing may have been dropped for the lack of one');

         // A channel replaces 36 bytes of indication with 4, so the first datagrams go the expensive
         // way and everything after them the cheap one
         CheckEqualsInt64(TURNNetwork.TotalBoundChannels,1,
                          aWhat+': exactly one channel for one peer');

         CheckAtLeastInt64(TURNNetwork.TotalChannelDataSent,1,
                           aWhat+': and it has to actually be used once it is confirmed');

         CheckAtLeastInt64(TURNNetwork.TotalChannelDataReceived,1,
                           aWhat+': in both directions');

         if aBehavior=RNL_TEST_TURN_SERVER_STALE_NONCE_ONCE then begin
          CheckAtLeastInt64(TURNNetwork.TotalStaleNonces,1,
                            aWhat+': the stale nonce has to have been dealt with rather than fatal');
         end;

        end;

       finally
        FreeAndNil(Client);
       end;

      finally
       FreeAndNil(TURNNetwork);
      end;

     finally
      FreeAndNil(Server);
     end;

    finally
     FreeAndNil(TURNServer);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 end;

begin

 TestBegin('an rnl connection runs over a turn relay');
 Watchdog:=TRNLTestWatchdog.Create('turn relay',240000);
 try

  RunAgainst(RNL_TEST_TURN_SERVER_CORRECT,'a correct relay',true);
  RunAgainst(RNL_TEST_TURN_SERVER_STALE_NONCE_ONCE,'a relay whose nonce goes stale',true);
  RunAgainst(RNL_TEST_TURN_SERVER_REQUIRE_SHA256,'a relay wanting sha-256 integrity',true);

  // No relay to be had, and the client still has to work: the socket was bound, only the allocation
  // failed, so everything goes out directly
  RunAgainst(RNL_TEST_TURN_SERVER_REFUSE_ALLOCATION,'a relay refusing to allocate',false,
             RNL_TURN_ADDRESS_FAMILY_POLICY_FROM_SOCKET,0,486);

  // Naming the family explicitly, which is what a deployment that knows its relay would do. Counted
  // once rather than twice although both allocate requests carry it: the server only gets as far as
  // looking at the attribute once the request is authenticated, and the first one goes out bare.
  RunAgainst(RNL_TEST_TURN_SERVER_CORRECT,'a relay asked for ipv4 explicitly',true,
             RNL_TURN_ADDRESS_FAMILY_POLICY_IPV4,1,0);

  // And a relay which cannot serve what was asked for. 440 is final: asking again unchanged would
  // get the same answer, so the client has to give up with the reason recorded rather than loop.
  RunAgainst(RNL_TEST_TURN_SERVER_REFUSE_ADDRESS_FAMILY,'a relay refusing that address family',false,
             RNL_TURN_ADDRESS_FAMILY_POLICY_IPV6,1,440);

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// The STUN message layer against a message somebody else built
// ---------------------------------------------------------------------------------------

// MESSAGE-INTEGRITY has one detail which is easy to get wrong and impossible to notice: the mac is
// computed over the message with the length field already counting the attribute which is about to
// be appended. Get that wrong on both sides of a test and both sides agree, the test passes, and
// nothing interoperates with anything.
//
// So this does not build a message and check it against itself. It takes the sample request out of
// RFC 5769 section 2.4 byte for byte - a message built by somebody else, with the mac somebody else
// computed - and asks whether it verifies. Then it builds the very same message from the same three
// attributes and asks whether every one of the 116 bytes comes out the same.
//
// The username in that vector is not ASCII, which is the point of it: it is six Japanese characters
// in UTF-8, so a length taken in characters rather than in bytes would show here.
procedure TestSTUNMessageIntegrityMatchesTheRFC5769Vector;
const RFC5769_LONG_TERM_REQUEST:array[0..115] of TRNLUInt8=
      (
       $00,$01,$00,$60,$21,$12,$a4,$42,$78,$ad,$34,$33,
       $c6,$ad,$72,$c0,$29,$da,$41,$2e,$00,$06,$00,$12,
       $e3,$83,$9e,$e3,$83,$88,$e3,$83,$aa,$e3,$83,$83,
       $e3,$82,$af,$e3,$82,$b9,$00,$00,$00,$15,$00,$1c,
       $66,$2f,$2f,$34,$39,$39,$6b,$39,$35,$34,$64,$36,
       $4f,$4c,$33,$34,$6f,$4c,$39,$46,$53,$54,$76,$79,
       $36,$34,$73,$41,$00,$14,$00,$0b,$65,$78,$61,$6d,
       $70,$6c,$65,$2e,$6f,$72,$67,$00,$00,$08,$00,$14,
       $f6,$70,$24,$65,$6d,$d6,$4a,$3e,$02,$b8,$e0,$71,
       $2e,$85,$c9,$a2,$8c,$a8,$96,$66
      );
      RFC5769_REALM='example.org';
      RFC5769_NONCE='f//499k954d6OL34oL9FSTvy64sA';
      // TheMatrIX, which is what the password of the vector reduces to once SASLprep has been over it
      RFC5769_PASSWORD='TheMatrIX';
      MESSAGE_INTEGRITY_POSITION=96;
var Watchdog:TRNLTestWatchdog;
    Message_:TRNLSTUNMessage;
    Credentials:TRNLTURNCredentials;
    Username:TRNLRawByteString;
    Broken:array[0..115] of TRNLUInt8;
    TransactionID:TRNLSTUNTransactionID;
    Built:PRNLUInt8Array;
    Index:TRNLSizeInt;
    AllBytesMatch:boolean;
begin

 TestBegin('the stun message layer agrees with the rfc 5769 long term credential vector');
 Watchdog:=TRNLTestWatchdog.Create('rfc 5769 vector',60000);
 try

  // Six characters, eighteen bytes
  Username:=#$e3+#$83+#$9e+#$e3+#$83+#$88+#$e3+#$83+#$aa+#$e3+#$83+#$83+#$e3+#$82+#$af+#$e3+#$82+#$b9;

  Credentials.Clear;
  try

   Credentials.Username:=Username;
   Credentials.Realm:=RFC5769_REALM;
   Credentials.Nonce:=RFC5769_NONCE;
   Credentials.Password:=RFC5769_PASSWORD;
   Credentials.UseSHA256:=false;
   Credentials.DeriveKey;

   CheckEqualsInt64(length(Username),18,'the username of the vector is eighteen bytes long');

   CheckEqualsInt64(Credentials.KeySize,16,'and the long term key derived from it is an md5 digest');

   if not Check(Message_.Assign(RFC5769_LONG_TERM_REQUEST,SizeOf(RFC5769_LONG_TERM_REQUEST)),
                'the message of the vector has to be readable at all') then begin
    exit;
   end;

   Check(Message_.VerifyMessageIntegrity(Credentials.Key[0],Credentials.KeySize),
         'and its message integrity has to verify under that key, which is the whole point: the mac '+
         'was computed by somebody else');

   // One bit somewhere in the middle of the message, so the mac no longer belongs to it
   Move(RFC5769_LONG_TERM_REQUEST[0],Broken[0],SizeOf(Broken));
   Broken[40]:=Broken[40] xor $01;
   if not Check(Message_.Assign(Broken,SizeOf(Broken)),'a message with one flipped bit still parses') then begin
    exit;
   end;

   Check(not Message_.VerifyMessageIntegrity(Credentials.Key[0],Credentials.KeySize),
         'while one flipped bit has to make it fail');

   // And now the other direction: the same three attributes, built here
   Move(RFC5769_LONG_TERM_REQUEST[8],TransactionID[0],SizeOf(TRNLSTUNTransactionID));
   Message_.Initialize(RNL_STUN_METHOD_BINDING or RNL_STUN_CLASS_REQUEST,TransactionID);
   Message_.AddStringAttribute(RNL_STUN_ATTRIBUTE_USERNAME,Username);
   Message_.AddStringAttribute(RNL_STUN_ATTRIBUTE_NONCE,RFC5769_NONCE);
   Message_.AddStringAttribute(RNL_STUN_ATTRIBUTE_REALM,RFC5769_REALM);
   Message_.AddMessageIntegrity(Credentials.Key[0],Credentials.KeySize);

   CheckEqualsInt64(Message_.Size,SizeOf(RFC5769_LONG_TERM_REQUEST),
                    'the message built here has to be exactly as long as the one in the vector');

   Built:=Message_.DataPointer;
   AllBytesMatch:=Message_.Size=SizeOf(RFC5769_LONG_TERM_REQUEST);
   if AllBytesMatch then begin
    for Index:=0 to SizeOf(RFC5769_LONG_TERM_REQUEST)-1 do begin
     if Built^[Index]<>RFC5769_LONG_TERM_REQUEST[Index] then begin
      AllBytesMatch:=false;
      Info('first difference at byte '+TRNLRawByteString(IntToStr(Index))+
           ': built '+TRNLRawByteString(IntToHex(Built^[Index],2))+
           ', vector '+TRNLRawByteString(IntToHex(RFC5769_LONG_TERM_REQUEST[Index],2)));
      break;
     end;
    end;
   end;

   Check(AllBytesMatch,'and every one of its bytes has to match, the twenty of the mac included');

   Info('message integrity at byte '+TRNLRawByteString(IntToStr(MESSAGE_INTEGRITY_POSITION))+
        ' of '+TRNLRawByteString(IntToStr(SizeOf(RFC5769_LONG_TERM_REQUEST)))+
        ', verified and rebuilt byte for byte');

  finally
   Credentials.Clear;
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Asking a STUN server without stopping the host
// ---------------------------------------------------------------------------------------

// TRNLSTUNClient.QueryOnSocket waits for its answer and consumes from the socket while it does, so it
// has to have that socket to itself. That makes it a startup tool: GatherCandidates and the nat
// mapping detection both belong between Start and the first Service call, and neither can be used
// again once the host is running. Which is exactly when it would be needed - a path changes, a nat
// drops its mapping, and the reflexive candidate that was gathered at startup is stale.
//
// So the host answers its own binding requests out of its own receive path. BeginSTUNQuery sends one,
// the service loop repeats it and gives up on it, and TakeSTUNResult hands the answer over.
//
// The third assertion is the one that matters most and is easy to forget: a new branch in the receive
// path must not swallow anything that belongs to a peer. A connection therefore runs over the very
// same socket throughout, and its messages have to arrive undisturbed.
procedure TestSTUNQueryWhileTheHostIsRunning;
const STUN_HOST='203.0.113.9';
      STUN_PORT=3482;
      SILENT_PORT=3483;
      MESSAGE_COUNT=6;
var Watchdog:TRNLTestWatchdog;
    Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    STUNServer,SilentServer:TRNLTestSTUNServer;
    HostPair:TRNLTestHostPair;
    STUNAddress,SilentAddress,Unused:TRNLAddress;
    Result_:TRNLHostSTUNResult;
    StartTime:TRNLTime;
    Index,Elapsed:TRNLSizeInt;
    Answered,TimedOut:boolean;
    AnsweredAddress:TRNLAddress;
    ElapsedMilliseconds:TRNLInt64;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  VirtualNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

begin

 TestBegin('a running host can ask a stun server without stopping');
 Watchdog:=TRNLTestWatchdog.Create('stun while running',120000);
 try

  Answered:=false;
  TimedOut:=false;
  FillChar(AnsweredAddress,SizeOf(TRNLAddress),#0);

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    STUNAddress:=AddressOf(STUN_HOST,STUN_PORT);
    SilentAddress:=AddressOf(STUN_HOST,SILENT_PORT);
    FillChar(Unused,SizeOf(TRNLAddress),#0);

    // Reports what it actually sees, so the answer says something rather than repeating a constant
    STUNServer:=TRNLTestSTUNServer.Create(Instance,VirtualNetwork,STUN_PORT,
                                          RNL_TEST_STUN_SERVER_REPORTING_SENDER,Unused,
                                          STUNAddress.Host);
    try
     SilentServer:=TRNLTestSTUNServer.Create(Instance,VirtualNetwork,SILENT_PORT,
                                             RNL_TEST_STUN_SERVER_SILENT,Unused,
                                             SilentAddress.Host);
     try

      HostPair:=TRNLTestHostPair.Create(Instance,VirtualNetwork);
      try

       // Short, so that the timeout half of this test does not take longer than the rest of it
       HostPair.Client.STUNQueryTimeout:=100;
       HostPair.Client.CountSTUNQueryAttempts:=3;

       if not Check(HostPair.Connect(5000),'the connection has to come up first') then begin
        exit;
       end;

       // Asked while the host is connected and being serviced, which is the whole point
       if not Check(HostPair.Client.BeginSTUNQuery(STUNAddress,0),
                    'a binding request has to go out on the running host') then begin
        exit;
       end;

       CheckEqualsInt64(HostPair.Client.CountPendingSTUNQueries,1,
                        'and be outstanding until it is answered');

       // Payload over the same socket at the same time, both ways
       for Index:=1 to MESSAGE_COUNT do begin
        HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,0));
       end;

       StartTime:=Instance.Time;
       repeat
        if not HostPair.Pump(10) then begin
         break;
        end;
        while HostPair.Client.TakeSTUNResult(Result_) do begin
         if Result_.Success then begin
          Answered:=true;
          AnsweredAddress:=Result_.MappedAddress;
         end;
        end;
       until (Answered and (HostPair.ServerReceivedMessages.Count>=MESSAGE_COUNT)) or
             (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=5000);

       Info('mapped address '+TRNLRawByteString(AnsweredAddress.ToString)+
            ', queries '+TRNLRawByteString(IntToStr(HostPair.Client.TotalSTUNQueries))+
            ', answered '+TRNLRawByteString(IntToStr(HostPair.Client.TotalAnsweredSTUNQueries))+
            ', messages through '+TRNLRawByteString(IntToStr(HostPair.ServerReceivedMessages.Count)));

       Check(Answered,'the answer has to arrive through the running host');

       CheckEqualsInt64(HostPair.Client.TotalAnsweredSTUNQueries,1,
                        'counted as answered');

       CheckEqualsInt64(HostPair.Client.CountPendingSTUNQueries,0,
                        'and nothing left outstanding');

       // No nat in this construction, so the server sees the client under the address it is bound to
       Check(AnsweredAddress.Port=HostPair.Client.Address.Port,
             'and with no nat in the way the mapped port has to be the one the socket is bound to');

       // The point of running it alongside a connection
       CheckAtLeastInt64(HostPair.ServerReceivedMessages.Count,MESSAGE_COUNT,
                         'while every message of the connection still arrives, which is what shows '+
                         'that the new branch in the receive path swallows nothing');

       // And a server which never answers has to end as a failure rather than as silence
       if not Check(HostPair.Client.BeginSTUNQuery(SilentAddress,0),
                    'a request towards a silent server also goes out') then begin
        exit;
       end;

       StartTime:=Instance.Time;
       repeat
        if not HostPair.Pump(10) then begin
         break;
        end;
        while HostPair.Client.TakeSTUNResult(Result_) do begin
         if not Result_.Success then begin
          TimedOut:=true;
         end;
        end;
       until TimedOut or (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=5000);

       ElapsedMilliseconds:=TRNLTime.RelativeDifference(Instance.Time,StartTime);

       Info('the silent server was given up on after '+TRNLRawByteString(IntToStr(ElapsedMilliseconds))+
            ' ms, timed out '+TRNLRawByteString(IntToStr(HostPair.Client.TotalTimedOutSTUNQueries))+
            ', requests seen by it '+TRNLRawByteString(IntToStr(SilentServer.CountRequests)));

       Check(TimedOut,'a server which never answers has to end as a failed result, not as silence');

       CheckEqualsInt64(HostPair.Client.TotalTimedOutSTUNQueries,1,
                        'counted as timed out');

       // Three attempts of a hundred milliseconds, so this has to be over well inside a second
       CheckAtMostInt64(ElapsedMilliseconds,2000,
                        'and it has to give up after its attempts rather than wait for ever');

       CheckAtLeastInt64(SilentServer.CountRequests,2,
                         'having asked more than once before giving up');

      finally
       FreeAndNil(HostPair);
      end;

     finally
      FreeAndNil(SilentServer);
     end;
    finally
     FreeAndNil(STUNServer);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// A certificate instead of a pinned key
// ---------------------------------------------------------------------------------------

// Pinning the long term key of the counter side works, and it is what a client had to do until now.
// What it cannot do is scale: one pinned key per server, configured out of band, and rotating a key
// means reconfiguring every client. A certificate turns that into one authority key which vouches for
// as many servers as the authority likes.
//
// The security gain is not the rotation, though, it is the ordering. The authentication request carries
// the server's identity and the response to it carries the client's authentication token. So the
// certificate is checked before the token is handed over, which closes the hole a bearer token leaves
// open: whoever terminates two handshakes reads the token out of the client's response and presents it
// to the real server as their own.
//
// Every part of this is asserted the same way: the same construction, once with the thing correct and
// once with exactly one thing wrong.
procedure TestCertificateIsCheckedBeforeTheTokenIsHandedOver;
const SERVER_PORT=18650;
      CLIENT_PORT=18651;
      MESSAGE_COUNT=3;
      // Minutes since the certificate epoch. Something in the middle, so that both a window around it
      // and windows entirely before and after it can be expressed.
      NOW_MINUTES=300000;
var Watchdog:TRNLTestWatchdog;
    AuthorityPublicKey,AuthorityPrivateKey:TRNLKey;
    OtherAuthorityPublicKey,OtherAuthorityPrivateKey:TRNLKey;
    ServerSubject,OtherSubject:TRNLCertificateSubject;
    RandomGenerator:TRNLRandomGenerator;
    Index:TRNLSizeInt;

 // Runs one connection attempt and says whether it came up. Everything the test varies is a parameter,
 // so that any two runs differ in exactly one thing.
 function Attempt(const aIssueCertificate:boolean;
                  const aValidFrom,aValidUntil:TRNLUInt32;
                  const aSignedByOtherAuthority:boolean;
                  const aCertificateSubject:PRNLCertificateSubject;
                  const aExpectedSubject:PRNLCertificateSubject;
                  const aClientClockMinutes:TRNLUInt32;
                  const aRequireCertificate:boolean;
                  out aVerdict:TRNLCertificateVerdict;
                  out aCountAccepted,aCountRejected:TRNLUInt64):boolean;
 var Instance:TRNLInstance;
     VirtualNetwork:TRNLVirtualNetwork;
     Server,Client:TRNLHost;
     ServerAddress:TRNLAddress;
     Certificate:TRNLCertificate;
     Peer:TRNLPeer;
     Event:TRNLHostEvent;
     StartTime:TRNLTime;
     Connected:boolean;
     Subject:TRNLCertificateSubject;
 begin

  result:=false;
  aVerdict:=RNL_CERTIFICATE_VERDICT_ABSENT;
  aCountAccepted:=0;
  aCountRejected:=0;
  Connected:=false;

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    FillChar(ServerAddress,SizeOf(TRNLAddress),#0);
    VirtualNetwork.AddressSetHost(ServerAddress,'127.0.0.1');
    ServerAddress.Port:=SERVER_PORT;

    Server:=TRNLHost.Create(Instance,VirtualNetwork);
    try

     Server.Address.Host:=ServerAddress.Host;
     Server.Address.Port:=SERVER_PORT;
     // A certificate needs an area to travel in, and 1.0.0 has none
     Server.TranscriptBindingMode:=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED;

     if aIssueCertificate then begin
      if assigned(aCertificateSubject) then begin
       Subject:=aCertificateSubject^;
      end else begin
       Subject:=ServerSubject;
      end;
      if aSignedByOtherAuthority then begin
       TRNLCertificateUtils.Issue(Certificate,Subject,Server.LongTermPublicKey,
                                  aValidFrom,aValidUntil,
                                  OtherAuthorityPrivateKey,OtherAuthorityPublicKey);
      end else begin
       TRNLCertificateUtils.Issue(Certificate,Subject,Server.LongTermPublicKey,
                                  aValidFrom,aValidUntil,
                                  AuthorityPrivateKey,AuthorityPublicKey);
      end;
      Server.SetCertificate(Certificate);
     end;

     Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     Client:=TRNLHost.Create(Instance,VirtualNetwork);
     try

      Client.Address.Host:=ServerAddress.Host;
      Client.Address.Port:=CLIENT_PORT;
      Client.TranscriptBindingMode:=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED;
      // Only the one authority, so a certificate from the other one has to fail
      Client.AddCertificateAuthorityPublicKey(AuthorityPublicKey);
      Client.CurrentTimeMinutes:=aClientClockMinutes;
      Client.RequireCertificate:=aRequireCertificate;
      Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      Peer:=Client.Connect(ServerAddress,1,0,nil,nil,nil,aExpectedSubject);
      if assigned(Peer) then begin
       Peer.IncRef;
       try
        StartTime:=Instance.Time;
        Event.Initialize;
        try
         repeat
          while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
           Event.Free;
          end;
          Event.Free;
          while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
           if Event.Type_=RNL_HOST_EVENT_TYPE_PEER_APPROVAL then begin
            Connected:=true;
           end;
           Event.Free;
          end;
          Event.Free;
          Sleep(1);
         until Connected or (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=1500);
        finally
         Event.Free;
        end;
       finally
        Peer.DecRef;
       end;
      end;

      aVerdict:=Client.LastCertificateVerdict;
      aCountAccepted:=Client.TotalAcceptedCertificates;
      aCountRejected:=Client.TotalRejectedCertificates;
      result:=Connected;

     finally
      FreeAndNil(Client);
     end;

    finally
     FreeAndNil(Server);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 end;

 procedure CheckCase(const aWhat:TRNLRawByteString;
                     const aIssueCertificate:boolean;
                     const aValidFrom,aValidUntil:TRNLUInt32;
                     const aSignedByOtherAuthority:boolean;
                     const aCertificateSubject,aExpectedSubject:PRNLCertificateSubject;
                     const aClientClockMinutes:TRNLUInt32;
                     const aRequireCertificate:boolean;
                     const aExpectConnected:boolean;
                     const aExpectedVerdict:TRNLCertificateVerdict;
                     // How often the refusal is expected to happen. One for a verdict which is final,
                     // because then the attempt is over; more than one where the attempt stays alive and
                     // keeps being refused, which is only the case for a window that has not opened yet.
                     const aExpectedRejections:TRNLInt64=1);
 var Connected:boolean;
     Verdict:TRNLCertificateVerdict;
     Accepted,Rejected:TRNLUInt64;
 begin
  Connected:=Attempt(aIssueCertificate,aValidFrom,aValidUntil,aSignedByOtherAuthority,
                     aCertificateSubject,aExpectedSubject,aClientClockMinutes,aRequireCertificate,
                     Verdict,Accepted,Rejected);
  Info(aWhat+': connected '+TRNLRawByteString(BoolToStr(Connected,true))+
       ', verdict '+TRNLRawByteString(IntToStr(TRNLInt32(Verdict)))+
       ', accepted '+TRNLRawByteString(IntToStr(Accepted))+
       ', rejected '+TRNLRawByteString(IntToStr(Rejected)));
  Check(Connected=aExpectConnected,
        aWhat+': the connection has to '+TRNLRawByteString(BoolToStr(aExpectConnected,true))+' come up');
  Check(Verdict=aExpectedVerdict,
        aWhat+': and the verdict has to be '+TRNLRawByteString(IntToStr(TRNLInt32(aExpectedVerdict)))+
        ' rather than '+TRNLRawByteString(IntToStr(TRNLInt32(Verdict))));
  if aExpectConnected then begin
   CheckEqualsInt64(Rejected,0,aWhat+': and nothing may have been refused along the way');
  end else if aExpectedRejections=1 then begin
   // The point of giving up on a final verdict: refused once and done, rather than refused again every
   // hundred milliseconds until the pending connection timeout expires
   CheckEqualsInt64(Rejected,1,
                    aWhat+': and a final verdict has to end the attempt after one refusal rather '+
                    'than being arrived at again until the timeout');
  end else begin
   CheckAtLeastInt64(Rejected,aExpectedRejections,
                     aWhat+': and a verdict which may still change has to leave the attempt alive');
  end;
 end;

begin

 TestBegin('a certificate is checked before the authentication token is handed over');
 Watchdog:=TRNLTestWatchdog.Create('certificate',180000);
 try

  RandomGenerator:=TRNLRandomGenerator.Create;
  try
   TRNLED25519.GeneratePublicPrivateKeyPair(RandomGenerator,AuthorityPublicKey,AuthorityPrivateKey);
   TRNLED25519.GeneratePublicPrivateKeyPair(RandomGenerator,OtherAuthorityPublicKey,OtherAuthorityPrivateKey);
  finally
   FreeAndNil(RandomGenerator);
  end;

  for Index:=0 to SizeOf(TRNLCertificateSubject)-1 do begin
   ServerSubject[Index]:=TRNLUInt8($40+Index);
   OtherSubject[Index]:=TRNLUInt8($80+Index);
  end;

  // The case everything else is a variation of: issued by the accepted authority, no time bounds at
  // all, and the client asks for that very subject
  CheckCase('a valid certificate for the expected subject',
            true,0,0,false,nil,@ServerSubject,0,false,
            true,RNL_CERTIFICATE_VERDICT_ACCEPTED);

  // One thing wrong: the wrong authority signed it. Nothing else differs.
  CheckCase('the same certificate from an authority the client does not accept',
            true,0,0,true,nil,@ServerSubject,0,false,
            false,RNL_CERTIFICATE_VERDICT_BAD_SIGNATURE);

  // One thing wrong: it is for somebody else
  CheckCase('a valid certificate for a different subject',
            true,0,0,false,@OtherSubject,@ServerSubject,0,false,
            false,RNL_CERTIFICATE_VERDICT_WRONG_SUBJECT);

  // Time bounds, with a clock which says the window has passed
  CheckCase('a certificate whose window has passed',
            true,NOW_MINUTES-1000,NOW_MINUTES-500,false,nil,@ServerSubject,NOW_MINUTES,false,
            false,RNL_CERTIFICATE_VERDICT_EXPIRED);

  CheckCase('a certificate whose window has not started',
            true,NOW_MINUTES+500,NOW_MINUTES+1000,false,nil,@ServerSubject,NOW_MINUTES,false,
            false,RNL_CERTIFICATE_VERDICT_NOT_YET_VALID,2);

  // The same certificate, inside its window
  CheckCase('a certificate inside its window',
            true,NOW_MINUTES-500,NOW_MINUTES+500,false,nil,@ServerSubject,NOW_MINUTES,false,
            true,RNL_CERTIFICATE_VERDICT_ACCEPTED);

  // A validity period and no clock to hold it against. Refused, because what cannot be checked cannot
  // be vouched for - the tempting alternative of waving it through is what makes such a field
  // decorative.
  CheckCase('a certificate with a window against a client with no clock',
            true,NOW_MINUTES-500,NOW_MINUTES+500,false,nil,@ServerSubject,0,false,
            false,RNL_CERTIFICATE_VERDICT_NO_CLOCK);

  // No certificate at all. Nothing asked for it, so nothing is missing.
  CheckCase('no certificate and nobody asking for one',
            false,0,0,false,nil,nil,0,false,
            true,RNL_CERTIFICATE_VERDICT_ABSENT);

  // No certificate, but the client insists on one
  CheckCase('no certificate against a client which requires one',
            false,0,0,false,nil,nil,0,true,
            false,RNL_CERTIFICATE_VERDICT_ABSENT);

  // No certificate, and the client named a subject it expects. That has to be a refusal as well, or
  // the expectation could be satisfied by not presenting one at all.
  CheckCase('no certificate against a client which expects a subject',
            false,0,0,false,nil,@ServerSubject,0,false,
            false,RNL_CERTIFICATE_VERDICT_ABSENT);

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// ---------------------------------------------------------------------------------------
// Peer capacity
// ---------------------------------------------------------------------------------------

// A host has to accept exactly as many incoming connections as MaximumCountPeers says, and the
// incoming path has to agree with the outgoing one about that number. The two are separate pieces
// of code, so they can and did drift apart: the incoming side asked whether the count would still
// be strictly below the maximum after adding the peer, which admitted one fewer, while the
// outgoing side admits while the current count is below the maximum.
//
// A capacity which is off by one is easy to miss, because it only shows up once a host is actually
// full, and it then looks like an ordinary rejection rather than like a defect.
procedure TestHostAcceptsExactlyItsConfiguredPeerCapacity;
const SERVER_PORT=18264;
      FIRST_CLIENT_PORT=18265;
      MAXIMUM_COUNT_PEERS=3;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Server:TRNLHost;
    Clients:array of TRNLHost;
    Peers:array of TRNLPeer;
    ServerAddress:TRNLAddress;
    Event:TRNLHostEvent;
    Index,CountConnected,CountDenied:TRNLSizeInt;
    StartTime:TRNLTime;
    Watchdog:TRNLTestWatchdog;

 procedure PumpAll;
 var HostIndex:TRNLSizeInt;
 begin
  Event.Initialize;
  try
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    Event.Free;
   end;
   Event.Free;
   for HostIndex:=0 to length(Clients)-1 do begin
    while Clients[HostIndex].Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
     case Event.Type_ of
      RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
       inc(CountConnected);
      end;
      RNL_HOST_EVENT_TYPE_PEER_DENIAL:begin
       inc(CountDenied);
      end;
      else begin
      end;
     end;
     Event.Free;
    end;
    Event.Free;
   end;
  finally
   Event.Free;
  end;
 end;

begin

 TestBegin('a host accepts exactly its configured peer capacity');
 Watchdog:=TRNLTestWatchdog.Create('peer capacity',120000);
 try

  CountConnected:=0;
  CountDenied:=0;
  Clients:=nil;
  Peers:=nil;

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try

    Server:=TRNLHost.Create(Instance,Network);
    try

     Server.Address.Host:=RNL_HOST_ANY;
     Server.Address.Port:=SERVER_PORT;
     Server.MaximumCountPeers:=MAXIMUM_COUNT_PEERS;
     Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     Network.AddressSetHost(ServerAddress,'127.0.0.1');
     ServerAddress.Port:=SERVER_PORT;

     // One more client than the server may accept, so that the last one has to be turned away and
     // the boundary is exercised from both sides
     SetLength(Clients,MAXIMUM_COUNT_PEERS+1);
     SetLength(Peers,MAXIMUM_COUNT_PEERS+1);

     try

      for Index:=0 to length(Clients)-1 do begin
       Clients[Index]:=TRNLHost.Create(Instance,Network);
       Clients[Index].Address.Host:=RNL_HOST_ANY;
       Clients[Index].Address.Port:=FIRST_CLIENT_PORT+Index;
       Clients[Index].Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
       Peers[Index]:=Clients[Index].Connect(ServerAddress,1,0);
       if assigned(Peers[Index]) then begin
        Peers[Index].IncRef;
       end;
      end;

      StartTime:=Instance.Time;
      repeat
       PumpAll;
       Sleep(1);
      until ((CountConnected+CountDenied)>=length(Clients)) or
            (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=15000);

      Info('MaximumCountPeers: '+TRNLRawByteString(IntToStr(MAXIMUM_COUNT_PEERS))+
           ', clients attempting: '+TRNLRawByteString(IntToStr(length(Clients))));
      Info('connected: '+TRNLRawByteString(IntToStr(CountConnected))+
           ', denied: '+TRNLRawByteString(IntToStr(CountDenied))+
           ', server CountPeers: '+TRNLRawByteString(IntToStr(Server.CountPeers)));

      CheckEqualsInt64(CountConnected,MAXIMUM_COUNT_PEERS,
                       'the server must accept exactly as many peers as it was configured for, '+
                       'no fewer');

      CheckEqualsInt64(Server.CountPeers,MAXIMUM_COUNT_PEERS,
                       'and it must actually be holding that many peers');

      CheckAtLeastInt64(CountDenied,1,
                        'the one client beyond the capacity has to be turned away, so the limit '+
                        'is not simply ignored either');

     finally
      for Index:=0 to length(Peers)-1 do begin
       if assigned(Peers[Index]) then begin
        Peers[Index].DecRef;
       end;
      end;
      for Index:=0 to length(Clients)-1 do begin
       FreeAndNil(Clients[Index]);
      end;
     end;

    finally
     FreeAndNil(Server);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

function EitherText(const aCondition:boolean;const aWhenTrue,aWhenFalse:TRNLRawByteString):TRNLRawByteString;
begin
 if aCondition then begin
  result:=aWhenTrue;
 end else begin
  result:=aWhenFalse;
 end;
end;

procedure TestTranscriptBindingCoversTheCleartextHandshakeFields;
const FIRST_PORT=18320;
      THROTTLED_TO_BITS_PER_SECOND=1;
var PortOffset:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;

 // Runs one handshake in one mode while one field of the connection request is being overwritten,
 // and reports whether it came up and what the server ended up believing about the client's limit
 procedure RunScenario(const aMode:TRNLProtocolTranscriptBindingMode;
                       const aOffset:TRNLSizeUInt;
                       const aValue;
                       const aValueLength:TRNLSizeUInt;
                       out aConnected:boolean;
                       out aServerSeenIncomingBandwidthLimit:TRNLUInt32);
 var Instance:TRNLInstance;
     VirtualNetwork:TRNLVirtualNetwork;
     FaultInjector:TRNLNetworkFaultInjector;
     HostPair:TRNLTestHostPair;
 begin
  aConnected:=false;
  aServerSeenIncomingBandwidthLimit:=0;
  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try
     FaultInjector.RewriteOutgoingHandshakeField(HandshakePacketType(RNL_PROTOCOL_HANDSHAKE_PACKET_TYPE_CONNECTION_REQUEST),
                                                 aOffset,
                                                 aValue,
                                                 aValueLength);
     HostPair:=TRNLTestHostPair.Create(Instance,
                                       FaultInjector,
                                       FIRST_PORT+(PortOffset*2),
                                       FIRST_PORT+(PortOffset*2)+1);
     try
      HostPair.Client.TranscriptBindingMode:=aMode;
      HostPair.Server.TranscriptBindingMode:=aMode;
      if aMode=RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF then begin
       aConnected:=HostPair.Connect(5000);
      end else begin
       // Nothing to wait for once the signature check has turned it down
       aConnected:=HostPair.Connect(2000);
      end;
      if aConnected and assigned(HostPair.ServerPeer) then begin
       aServerSeenIncomingBandwidthLimit:=HostPair.ServerPeer.RemoteIncomingBandwidthLimit;
      end;
     finally
      FreeAndNil(HostPair);
     end;
    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;
  inc(PortOffset);
 end;

var Probe:TRNLProtocolHandshakePacketConnectionRequest;
    ThrottleValue:TRNLUInt32;
    TokenFiller:array[0..15] of TRNLUInt8;
    Index:TRNLSizeInt;
    Connected:boolean;
    SeenLimit:TRNLUInt32;
begin

 TestBegin('the transcript binding covers the cleartext handshake fields');
 Watchdog:=TRNLTestWatchdog.Create('transcript binding coverage',180000);
 try

  PortOffset:=0;
  ThrottleValue:=TRNLEndianness.HostToLittleEndian32(THROTTLED_TO_BITS_PER_SECOND);
  for Index:=Low(TokenFiller) to High(TokenFiller) do begin
   TokenFiller[Index]:=TRNLUInt8($5a);
  end;

  // The bandwidth limit, which is the field that makes this more than a formality. It is not
  // decoration: the server hands it straight to the rate limiter which paces everything it sends
  // to that peer, so whoever can rewrite it decides how fast the connection may go.

  RunScenario(RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF,
              HandshakeFieldOffset(Probe,Probe.IncomingBandwidthLimit),
              ThrottleValue,SizeOf(ThrottleValue),Connected,SeenLimit);

  Info('bandwidth limit rewritten, binding off: connected '+
       TRNLRawByteString(BoolToStr(Connected,true))+
       ', server believes the limit is '+TRNLRawByteString(IntToStr(SeenLimit))+' bit/s');

  Check(Connected,'without the binding the handshake completes although the request was altered');

  CheckEqualsInt64(SeenLimit,THROTTLED_TO_BITS_PER_SECOND,
                   'and the altered value is what the server ends up pacing that peer by, which '+
                   'is a connection throttled to nothing without a single check complaining');

  RunScenario(RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED,
              HandshakeFieldOffset(Probe,Probe.IncomingBandwidthLimit),
              ThrottleValue,SizeOf(ThrottleValue),Connected,SeenLimit);

  Info('bandwidth limit rewritten, binding required: connected '+
       TRNLRawByteString(BoolToStr(Connected,true)));

  Check(not Connected,'with the binding required the same alteration breaks the signature check '+
                      'and the handshake fails instead of quietly degrading');

  // The connection token, which nothing looks at while token checking is off. That makes it the
  // clean measure of coverage on its own: with the binding off nothing at all notices the change,
  // so a failure with the binding on can only come from the transcript.

  RunScenario(RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF,
              HandshakeFieldOffset(Probe,Probe.ConnectionToken),
              TokenFiller,SizeOf(TokenFiller),Connected,SeenLimit);

  Info('connection token rewritten, binding off: connected '+
       TRNLRawByteString(BoolToStr(Connected,true)));

  Check(Connected,'an unchecked connection token can be rewritten freely without the binding');

  RunScenario(RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED,
              HandshakeFieldOffset(Probe,Probe.ConnectionToken),
              TokenFiller,SizeOf(TokenFiller),Connected,SeenLimit);

  Info('connection token rewritten, binding required: connected '+
       TRNLRawByteString(BoolToStr(Connected,true)));

  Check(not Connected,'and with the binding it cannot, which shows the transcript really covers '+
                      'the field and not merely something else that happens to change with it');

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestGatherCandidatesFindsHostAndServerReflexive;
const HOST_PORT=18440;
      STUN_PORT=18441;
      REFLEXIVE_HOST='203.0.113.7';
      REFLEXIVE_PORT=51234;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    STUNServer:TRNLTestSTUNServer;
    Host:TRNLHost;
    STUNServerAddress,ReportedAddress:TRNLAddress;
    STUNServers:array[0..0] of TRNLAddress;
    Candidates:TRNLCandidates;
    Index,CountHost,CountReflexive:TRNLSizeInt;
    ReflexiveCorrect:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('gathering candidates finds the host and the server reflexive one');
 Watchdog:=TRNLTestWatchdog.Create('gather candidates',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try

    FillChar(ReportedAddress,SizeOf(TRNLAddress),#0);
    Network.AddressSetHost(ReportedAddress,REFLEXIVE_HOST);
    ReportedAddress.Port:=REFLEXIVE_PORT;

    STUNServer:=TRNLTestSTUNServer.Create(Instance,Network,STUN_PORT,
                                          RNL_TEST_STUN_SERVER_CORRECT,ReportedAddress);
    try

     Host:=TRNLHost.Create(Instance,Network);
     try

      Host.Address.Host:=RNL_HOST_ANY;
      Host.Address.Port:=HOST_PORT;
      Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      FillChar(STUNServerAddress,SizeOf(TRNLAddress),#0);
      Network.AddressSetHost(STUNServerAddress,'127.0.0.1');
      STUNServerAddress.Port:=STUN_PORT;
      STUNServers[0]:=STUNServerAddress;

      // Between Start and the first Service, which is the only place this belongs: it reads from the
      // host's own socket while it waits for the answer
      if not Check(Host.GatherCandidates(STUNServers,Candidates,1000),
                   'gathering has to come up with something') then begin
       exit;
      end;

      CountHost:=0;
      CountReflexive:=0;
      ReflexiveCorrect:=false;
      for Index:=0 to length(Candidates)-1 do begin
       case Candidates[Index].Kind of
        RNL_CANDIDATE_KIND_HOST:begin
         inc(CountHost);
        end;
        RNL_CANDIDATE_KIND_SERVER_REFLEXIVE:begin
         inc(CountReflexive);
         ReflexiveCorrect:=Candidates[Index].Address.Host.Equals(ReportedAddress.Host) and
                           (Candidates[Index].Address.Port=REFLEXIVE_PORT);
        end;
        else begin
        end;
       end;
       Info('candidate '+TRNLRawByteString(IntToStr(Index))+': kind '+
            TRNLRawByteString(IntToStr(TRNLInt32(Candidates[Index].Kind)))+
            ', socket '+TRNLRawByteString(IntToStr(Candidates[Index].SocketIndex))+
            ', priority '+TRNLRawByteString(IntToStr(Candidates[Index].Priority))+
            ', address '+TRNLRawByteString(Candidates[Index].Address.ToString));
      end;

      CheckAtLeastInt64(CountHost,1,
                        'there has to be at least one host candidate. The virtual network has no '+
                        'interfaces to enumerate, so what the socket is bound to is the only one, '+
                        'and it is a true one');

      CheckEqualsInt64(CountReflexive,1,
                       'and exactly one server reflexive candidate, since one stun server answered');

      Check(ReflexiveCorrect,
            'which carries the address the stun server reported and not the local one');

      // Host beats server reflexive, always, which is what makes the direct path get tried first
      Check((length(Candidates)>1) and
            (Candidates[0].Kind=RNL_CANDIDATE_KIND_HOST),
            'and the list comes back with a host candidate in front');

      CheckEqualsInt64(length(Host.LocalCandidates),length(Candidates),
                       'the host remembers what was gathered');

     finally
      FreeAndNil(Host);
     end;

    finally
     FreeAndNil(STUNServer);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestSimultaneousConnectResolvesToOneConnection;
const HOST_A_PORT=18470;
      HOST_B_PORT=18471;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    HostA,HostB:TRNLHost;
    AddressA,AddressB:TRNLAddress;
    PeerA,PeerB:TRNLPeer;
    Event:TRNLHostEvent;
    StartTime:TRNLTime;
    CountApprovalsA,CountIncomingA,CountApprovalsB,CountIncomingB:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;

 function CandidateOf(const aAddress:TRNLAddress):TRNLCandidates;
 begin
  result:=nil;
  SetLength(result,1);
  FillChar(result[0],SizeOf(TRNLCandidate),#0);
  result[0].Address:=aAddress;
  result[0].Kind:=RNL_CANDIDATE_KIND_HOST;
  result[0].Priority:=TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_HOST,0);
 end;

 procedure Pump(const aHost:TRNLHost;var aCountApprovals,aCountIncoming:TRNLSizeInt);
 begin
  while aHost.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
   case Event.Type_ of
    RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
     inc(aCountApprovals);
    end;
    RNL_HOST_EVENT_TYPE_PEER_CONNECT:begin
     inc(aCountIncoming);
    end;
    else begin
    end;
   end;
   Event.Free;
  end;
  Event.Free;
 end;

begin

 TestBegin('two hosts connecting to each other at once end up with one connection');
 Watchdog:=TRNLTestWatchdog.Create('simultaneous connect',120000);
 try

  CountApprovalsA:=0;
  CountIncomingA:=0;
  CountApprovalsB:=0;
  CountIncomingB:=0;

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try

    FillChar(AddressA,SizeOf(TRNLAddress),#0);
    Network.AddressSetHost(AddressA,'127.0.0.1');
    AddressB:=AddressA;
    AddressA.Port:=HOST_A_PORT;
    AddressB.Port:=HOST_B_PORT;

    HostA:=TRNLHost.Create(Instance,Network);
    try
     HostA.Address.Host:=AddressA.Host;
     HostA.Address.Port:=HOST_A_PORT;
     HostA.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     HostB:=TRNLHost.Create(Instance,Network);
     try
      HostB.Address.Host:=AddressB.Host;
      HostB.Address.Port:=HOST_B_PORT;
      HostB.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      // Both at once, which is what two peers that punched at each other would do
      PeerA:=HostA.ConnectViaCandidates(CandidateOf(AddressB));
      PeerB:=HostB.ConnectViaCandidates(CandidateOf(AddressA));

      if not Check(assigned(PeerA) and assigned(PeerB),
                   'both sides can start an attempt') then begin
       exit;
      end;
      PeerA.IncRef;
      PeerB.IncRef;
      try

       StartTime:=Instance.Time;
       Event.Initialize;
       try
        repeat
         Pump(HostA,CountApprovalsA,CountIncomingA);
         Pump(HostB,CountApprovalsB,CountIncomingB);
         Sleep(1);
        until TRNLTime.RelativeDifference(Instance.Time,StartTime)>=3000;
       finally
        Event.Free;
       end;

       Info('host A: '+TRNLRawByteString(IntToStr(CountApprovalsA))+' approval(s), '+
            TRNLRawByteString(IntToStr(CountIncomingA))+' incoming connect(s); host B: '+
            TRNLRawByteString(IntToStr(CountApprovalsB))+' approval(s), '+
            TRNLRawByteString(IntToStr(CountIncomingB))+' incoming connect(s)');
       Info('resolution: A won '+TRNLRawByteString(IntToStr(HostA.TotalSimultaneousConnectsWon))+
            ' and gave up '+TRNLRawByteString(IntToStr(HostA.TotalSimultaneousConnectsGivenUp))+
            ', B won '+TRNLRawByteString(IntToStr(HostB.TotalSimultaneousConnectsWon))+
            ' and gave up '+TRNLRawByteString(IntToStr(HostB.TotalSimultaneousConnectsGivenUp)));

       // Exactly one of the two has to give way, because the salt comparison is antisymmetric
       CheckEqualsInt64(HostA.TotalSimultaneousConnectsGivenUp+HostB.TotalSimultaneousConnectsGivenUp,1,
                        'exactly one of the two gives way');

       CheckAtLeastInt64(HostA.TotalSimultaneousConnectsWon+HostB.TotalSimultaneousConnectsWon,1,
                         'and the other one keeps its own attempt');

       // The point of the whole thing: one connection, not two. One side ends up as the initiator
       // and sees an approval, the other one as the responder and sees an incoming connect. Without
       // the tie breaker both handshakes run to completion and every one of these is two.
       CheckEqualsInt64(CountApprovalsA+CountApprovalsB,1,'exactly one connection is approved');

       CheckEqualsInt64(CountIncomingA+CountIncomingB,1,'and exactly one is taken as incoming');

       // And the two are the two ends of the same connection, not two connections of which each
       // side happens to see one
       CheckEqualsInt64(CountApprovalsA+CountIncomingA,1,'host A holds exactly one end of it');

       CheckEqualsInt64(CountApprovalsB+CountIncomingB,1,'and host B the other one');

      finally
       PeerA.DecRef;
       PeerB.DecRef;
      end;

     finally
      FreeAndNil(HostB);
     end;

    finally
     FreeAndNil(HostA);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestHolePunchingOpensTheWayForAnIncomingConnection;
const INSIDE_HOST='10.0.0.2';
      EXTERNAL_HOST='198.51.100.1';
      CLIENT_HOST='203.0.113.10';
      STRANGER_HOST='203.0.113.99';
      SERVER_PORT=18460;
      CLIENT_PORT=18461;
      STRANGER_PORT=18462;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    NAT:TRNLTestNATNetwork;
    Server,Client:TRNLHost;
    ServerInside,ClientAddress,StrangerAddress,ExternalOfServer:TRNLAddress;
    ExternalHost,InsideHost:TRNLHostAddress;
    ServerCandidates,ClientCandidates:TRNLCandidates;
    StrangerSocket:TRNLSocket;
    Peer:TRNLPeer;
    Event:TRNLHostEvent;
    StartTime:TRNLTime;
    ConnectedWithoutPermission,ConnectedAfterPunching:boolean;
    CountPunched:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  VirtualNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

 function CandidateOf(const aAddress:TRNLAddress):TRNLCandidates;
 begin
  result:=nil;
  SetLength(result,1);
  FillChar(result[0],SizeOf(TRNLCandidate),#0);
  result[0].Address:=aAddress;
  result[0].Kind:=RNL_CANDIDATE_KIND_SERVER_REFLEXIVE;
  result[0].Priority:=TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_SERVER_REFLEXIVE,0);
 end;

 // Drives both hosts and keeps punching from the inside, the way an application waiting to be
 // reached would have to: a mapping is not permanent
 function PumpUntilConnected(const aMilliseconds:TRNLInt64;
                             const aKeepPunchingAt:TRNLCandidates):boolean;
 begin
  result:=false;
  StartTime:=Instance.Time;
  Event.Initialize;
  try
   repeat
    if length(aKeepPunchingAt)>0 then begin
     Server.PunchCandidates(aKeepPunchingAt);
    end;
    while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
     Event.Free;
    end;
    Event.Free;
    while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
     if Event.Type_=RNL_HOST_EVENT_TYPE_PEER_APPROVAL then begin
      result:=true;
     end;
     Event.Free;
    end;
    Event.Free;
    Sleep(1);
   until result or (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=aMilliseconds);
  finally
   Event.Free;
  end;
 end;

begin

 TestBegin('hole punching opens the way for an incoming connection');
 Watchdog:=TRNLTestWatchdog.Create('hole punching',120000);
 try

  ConnectedWithoutPermission:=false;
  ConnectedAfterPunching:=false;

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try

    ServerInside:=AddressOf(INSIDE_HOST,SERVER_PORT);
    ClientAddress:=AddressOf(CLIENT_HOST,CLIENT_PORT);
    StrangerAddress:=AddressOf(STRANGER_HOST,STRANGER_PORT);
    ExternalHost:=AddressOf(EXTERNAL_HOST,0).Host;
    InsideHost:=ServerInside.Host;

    // Port restricted, which is the common case and the one where punching is both necessary and
    // sufficient. Only a sender the inside has written to gets back in.
    NAT:=TRNLTestNATNetwork.Create(Instance,VirtualNetwork,RNL_TEST_NAT_PORT_RESTRICTED,
                                   ExternalHost,InsideHost);
    try

     NAT.AddInside(ServerInside);

     // Somebody has to be listening at the third party, because the virtual network only delivers
     // to an address a socket is bound to and reports a send to anywhere else as having sent
     // nothing. A real network swallows a datagram to a black hole and calls it sent; this one
     // cannot, so the third party gets a socket even though it never says anything.
     StrangerSocket:=NAT.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
     NAT.SocketBind(StrangerSocket,@StrangerAddress,RNL_IPV4);
     try

     Server:=TRNLHost.Create(Instance,NAT);
     try
      Server.Address.Host:=ServerInside.Host;
      Server.Address.ScopeID:=ServerInside.ScopeID;
      Server.Address.Port:=ServerInside.Port;
      Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      Client:=TRNLHost.Create(Instance,NAT);
      try
       Client.Address.Host:=ClientAddress.Host;
       Client.Address.ScopeID:=ClientAddress.ScopeID;
       Client.Address.Port:=ClientAddress.Port;
       Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

       // The server knocks at a third party. That creates its mapping, so it now has an external
       // address to be told about, but it grants the client nothing.
       CountPunched:=Server.PunchCandidates(CandidateOf(StrangerAddress));
       if not CheckEqualsInt64(CountPunched,1,'punching at a third party sends one datagram') then begin
        exit;
       end;

       if not Check(NAT.ExternalAddressOf(ServerInside,StrangerAddress,ExternalOfServer),
                    'and gives the server an external address to be reached at') then begin
        exit;
       end;

       Info('server is externally at '+TRNLRawByteString(ExternalOfServer.ToString));

       ServerCandidates:=CandidateOf(ExternalOfServer);
       ClientCandidates:=CandidateOf(ClientAddress);

       // The client is told that address, exactly as a signalling channel would carry it, and tries
       // it. The mapping exists, but the client has never been written to, so the filter drops it.
       Peer:=Client.ConnectViaCandidates(ServerCandidates);
       if not Check(assigned(Peer),'the client can start a connection attempt') then begin
        exit;
       end;
       Peer.IncRef;
       try
        ConnectedWithoutPermission:=PumpUntilConnected(1500,nil);
       finally
        Peer.Disconnect;
        Peer.DecRef;
       end;

       Info('without the server punching back: connected '+
            TRNLRawByteString(BoolToStr(ConnectedWithoutPermission,true))+
            ', filtered by the nat '+TRNLRawByteString(IntToStr(NAT.CountFilteredInbound)));

       Check(not ConnectedWithoutPermission,
             'knowing the external address is not enough on its own: a restricting nat drops a '+
             'sender its inside has never written to');

       CheckAtLeastInt64(NAT.CountFilteredInbound,1,
                         'and the nat really is what dropped it, rather than nothing having been sent');

       // Now the server knocks at the client as well, which is the punch. Same external address,
       // same everything, only the permission is new.
       Peer:=Client.ConnectViaCandidates(ServerCandidates);
       if not Check(assigned(Peer),'a second attempt can be started') then begin
        exit;
       end;
       Peer.IncRef;
       try
        ConnectedAfterPunching:=PumpUntilConnected(5000,ClientCandidates);
       finally
        Peer.DecRef;
       end;

       Info('with the server punching back: connected '+
            TRNLRawByteString(BoolToStr(ConnectedAfterPunching,true))+
            ', delivered through the nat '+TRNLRawByteString(IntToStr(NAT.CountDeliveredInbound)));

       Check(ConnectedAfterPunching,
             'once the server has written towards the client the very same attempt gets through, '+
             'which is the whole of hole punching');

      finally
       FreeAndNil(Client);
      end;

     finally
      FreeAndNil(Server);
     end;

     finally
      NAT.SocketDestroy(StrangerSocket);
     end;

    finally
     FreeAndNil(NAT);
    end;

   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestCandidatePriorityOrderAndSerialisation;
var Candidates,Restored:TRNLCandidates;
    Bytes:TBytes;
    Index:TRNLSizeInt;
    HostPriority,ReflexivePriority,RelayedPriority:TRNLUInt32;
    BaseA,BaseB,ServerA,ServerB:TRNLHostAddress;
    Truncated,Overlong,Tampered:TBytes;
begin

 TestBegin('candidate priority, order and serialisation');
 try

  // The type has to dominate the priority, otherwise a local preference could push a relayed
  // candidate ahead of a host one and every path would be tried in the wrong order
  HostPriority:=TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_HOST,0);
  ReflexivePriority:=TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_SERVER_REFLEXIVE,65535);
  RelayedPriority:=TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_RELAYED,65535);

  Check(HostPriority>ReflexivePriority,
        'a host candidate outranks a server reflexive one even at the lowest local preference');

  Check(ReflexivePriority>RelayedPriority,
        'and a server reflexive one outranks a relayed one');

  Check(TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_HOST,1)>
        TRNLCandidateUtils.Priority(RNL_CANDIDATE_KIND_HOST,0),
        'within one type the local preference is what orders them');

  // The foundation groups candidates which share a fate, so it has to depend on all three of kind,
  // base and server, and on nothing else
  FillChar(BaseA,SizeOf(TRNLHostAddress),#0);
  FillChar(BaseB,SizeOf(TRNLHostAddress),#0);
  FillChar(ServerA,SizeOf(TRNLHostAddress),#0);
  FillChar(ServerB,SizeOf(TRNLHostAddress),#0);
  BaseA.Addr[15]:=1;
  BaseB.Addr[15]:=2;
  ServerA.Addr[15]:=10;
  ServerB.Addr[15]:=11;

  CheckEqualsInt64(TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_HOST,BaseA,ServerA),
                   TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_HOST,BaseA,ServerA),
                   'the same kind, base and server always give the same foundation');

  Check(TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_HOST,BaseA,ServerA)<>
        TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_HOST,BaseB,ServerA),
        'a different base gives a different one');

  Check(TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_HOST,BaseA,ServerA)<>
        TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_HOST,BaseA,ServerB),
        'and so does a different server');

  Check(TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_HOST,BaseA,ServerA)<>
        TRNLCandidateUtils.Foundation(RNL_CANDIDATE_KIND_SERVER_REFLEXIVE,BaseA,ServerA),
        'and so does a different kind');

  // Deliberately built in the wrong order, so that sorting has something to do
  SetLength(Candidates,3);
  FillChar(Candidates[0],SizeOf(TRNLCandidate)*3,#0);
  Candidates[0].Kind:=RNL_CANDIDATE_KIND_RELAYED;
  Candidates[0].SocketIndex:=2;
  Candidates[0].Address.Port:=3000;
  Candidates[0].Priority:=RelayedPriority;
  Candidates[0].Foundation:=1;
  Candidates[1].Kind:=RNL_CANDIDATE_KIND_HOST;
  Candidates[1].SocketIndex:=0;
  Candidates[1].Address.Port:=3001;
  Candidates[1].Priority:=HostPriority;
  Candidates[1].Foundation:=2;
  Candidates[2].Kind:=RNL_CANDIDATE_KIND_SERVER_REFLEXIVE;
  Candidates[2].SocketIndex:=1;
  Candidates[2].Address.Port:=3002;
  Candidates[2].Priority:=ReflexivePriority;
  Candidates[2].Foundation:=3;

  TRNLCandidateUtils.SortByPriority(Candidates);

  Check((Candidates[0].Kind=RNL_CANDIDATE_KIND_HOST) and
        (Candidates[1].Kind=RNL_CANDIDATE_KIND_SERVER_REFLEXIVE) and
        (Candidates[2].Kind=RNL_CANDIDATE_KIND_RELAYED),
        'sorting puts the highest priority first, which is the order they are meant to be tried in');

  // Round trip
  Bytes:=TRNLCandidateUtils.Serialize(Candidates);

  if not Check(TRNLCandidateUtils.Deserialize(Bytes,Restored),
               'a serialised candidate list can be read back') then begin
   exit;
  end;

  if not CheckEqualsInt64(length(Restored),length(Candidates),
                          'with the same number of entries') then begin
   exit;
  end;

  for Index:=0 to length(Candidates)-1 do begin
   Check((Restored[Index].Kind=Candidates[Index].Kind) and
         (Restored[Index].SocketIndex=Candidates[Index].SocketIndex) and
         (Restored[Index].Priority=Candidates[Index].Priority) and
         (Restored[Index].Foundation=Candidates[Index].Foundation) and
         (Restored[Index].Address.Port=Candidates[Index].Address.Port) and
         Restored[Index].Address.Host.Equals(Candidates[Index].Address.Host),
         'and every field of entry '+TRNLRawByteString(IntToStr(Index))+' survives unchanged');
  end;

  // And the part that matters: this comes in over whatever channel the application chose, so it is
  // untrusted, and a length field must never be believed further than the buffer goes
  Truncated:=Copy(Bytes,0,length(Bytes)-1);
  Check(not TRNLCandidateUtils.Deserialize(Truncated,Restored),
        'a buffer one byte short of what its count announces is refused');

  SetLength(Overlong,length(Bytes)+1);
  Move(Bytes[0],Overlong[0],length(Bytes));
  Overlong[length(Bytes)]:=0;
  Check(not TRNLCandidateUtils.Deserialize(Overlong,Restored),
        'and so is one byte too many, since then it is not the message it claims to be');

  SetLength(Tampered,length(Bytes));
  Move(Bytes[0],Tampered[0],length(Bytes));
  Tampered[0]:=Tampered[0] xor $ff;
  Check(not TRNLCandidateUtils.Deserialize(Tampered,Restored),
        'a wrong signature is refused rather than read as candidates');

  SetLength(Tampered,length(Bytes));
  Move(Bytes[0],Tampered[0],length(Bytes));
  Tampered[4]:=99;
  Check(not TRNLCandidateUtils.Deserialize(Tampered,Restored),
        'and so is a version nobody knows');

  SetLength(Tampered,length(Bytes));
  Move(Bytes[0],Tampered[0],length(Bytes));
  // The kind field of the first entry, straight after the header and the address
  Tampered[8+SizeOf(TRNLAddress)]:=99;
  Check(not TRNLCandidateUtils.Deserialize(Tampered,Restored),
        'a candidate kind nobody defined is refused, since the priority arithmetic would otherwise '+
        'run on a value with no meaning');

  Check(not TRNLCandidateUtils.Deserialize(nil,Restored),
        'and an empty buffer is not a candidate list either');

 finally
  TestEnd;
 end;

end;

procedure TestNATNetworkSimulatesTheFourNATKinds;
const EXTERNAL_HOST='198.51.100.1';
      INSIDE_HOST='10.0.0.2';
      PEER_A_HOST='203.0.113.10';
      PEER_B_HOST='203.0.113.11';
      PEER_C_HOST='203.0.113.12';
      INSIDE_PORT=18420;
      PEER_A_PORT=18421;
      PEER_B_PORT=18422;
      PEER_C_PORT=18423;
      PEER_A_OTHER_PORT=18424;
      PAYLOAD='nat';
type TExpectation=record
      Name:TRNLRawByteString;
      Kind:TRNLTestNATKind;
      // Whether an inside socket keeps the same external port when it sends somewhere else
      SameExternalPort:boolean;
      // Whether a peer which was never written to gets in through an existing mapping
      StrangerGetsIn:boolean;
      // Whether the same host which was written to gets in from a different port
      OtherPortOfKnownHostGetsIn:boolean;
     end;
const EXPECTATIONS:array[0..3] of TExpectation=
       ((Name:'full cone';          Kind:RNL_TEST_NAT_FULL_CONE;          SameExternalPort:true;  StrangerGetsIn:true;  OtherPortOfKnownHostGetsIn:true),
        (Name:'address restricted'; Kind:RNL_TEST_NAT_ADDRESS_RESTRICTED; SameExternalPort:true;  StrangerGetsIn:false; OtherPortOfKnownHostGetsIn:true),
        (Name:'port restricted';    Kind:RNL_TEST_NAT_PORT_RESTRICTED;    SameExternalPort:true;  StrangerGetsIn:false; OtherPortOfKnownHostGetsIn:false),
        (Name:'symmetric';          Kind:RNL_TEST_NAT_SYMMETRIC;          SameExternalPort:false; StrangerGetsIn:false; OtherPortOfKnownHostGetsIn:false));
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    NAT:TRNLTestNATNetwork;
    ExternalHost,InsideHost:TRNLHostAddress;
    Inside,PeerA,PeerB,PeerC,PeerAOther:TRNLAddress;
    ExternalForA,ExternalForB,SeenSource,Target,ExpiredProbe:TRNLAddress;
    StartTime:TRNLTime;
    InsideSocket,SocketA,SocketB,SocketC,SocketAOther:TRNLSocket;
    Buffer:array[0..63] of TRNLUInt8;
    Index:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;

 function AddressOf(const aHost:TRNLRawByteString;const aPort:TRNLUInt16):TRNLAddress;
 begin
  FillChar(result,SizeOf(TRNLAddress),#0);
  VirtualNetwork.AddressSetHost(result,aHost);
  result.Port:=aPort;
 end;

 function BoundSocket(const aAddress:TRNLAddress):TRNLSocket;
 begin
  result:=NAT.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
  NAT.SocketBind(result,@aAddress,RNL_IPV4);
 end;

 // Sends the payload and reports whether it turned up at the other end
 function Deliver(const aFromSocket:TRNLSocket;const aTo:TRNLAddress;
                  const aToSocket:TRNLSocket;out aSeenSource:TRNLAddress):boolean;
 begin
  FillChar(aSeenSource,SizeOf(TRNLAddress),#0);
  result:=false;
  if NAT.Send(aFromSocket,@aTo,PAYLOAD[1],System.Length(PAYLOAD),RNL_IPV4)<>System.Length(PAYLOAD) then begin
   exit;
  end;
  result:=NAT.Receive(aToSocket,@aSeenSource,Buffer,SizeOf(Buffer),RNL_IPV4)=System.Length(PAYLOAD);
 end;

begin

 TestBegin('the nat network simulates the four nat kinds');
 Watchdog:=TRNLTestWatchdog.Create('nat simulator',120000);
 try

  for Index:=Low(EXPECTATIONS) to High(EXPECTATIONS) do begin

   Instance:=TRNLInstance.Create;
   try
    VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
    try

     // Four distinct outside hosts, because with everything on one host the difference between an
     // address restricted and a port restricted NAT would not be observable at all
     Inside:=AddressOf(INSIDE_HOST,INSIDE_PORT);
     PeerA:=AddressOf(PEER_A_HOST,PEER_A_PORT);
     PeerB:=AddressOf(PEER_B_HOST,PEER_B_PORT);
     PeerC:=AddressOf(PEER_C_HOST,PEER_C_PORT);
     PeerAOther:=AddressOf(PEER_A_HOST,PEER_A_OTHER_PORT);
     ExternalHost:=AddressOf(EXTERNAL_HOST,0).Host;
     InsideHost:=Inside.Host;

     NAT:=TRNLTestNATNetwork.Create(Instance,VirtualNetwork,EXPECTATIONS[Index].Kind,
                                    ExternalHost,InsideHost);
     try

      NAT.AddInside(Inside);

      InsideSocket:=BoundSocket(Inside);
      SocketA:=BoundSocket(PeerA);
      SocketB:=BoundSocket(PeerB);
      SocketC:=BoundSocket(PeerC);
      SocketAOther:=BoundSocket(PeerAOther);
      try

       // Nothing may get in while no mapping exists, not even through a full cone NAT: a mapping is
       // what an inside socket is reachable through, and none has been opened yet
       Target:=AddressOf(EXTERNAL_HOST,40000);
       Check(not Deliver(SocketA,Target,InsideSocket,SeenSource),
             EXPECTATIONS[Index].Name+': without a mapping nothing reaches the inside');

       // Inside to A, which opens a mapping and lets A answer
       if not Check(Deliver(InsideSocket,PeerA,SocketA,SeenSource),
                    EXPECTATIONS[Index].Name+': an inside socket can always send out') then begin
        exit;
       end;

       Check(SeenSource.Host.Equals(ExternalHost) and (SeenSource.Port<>INSIDE_PORT),
             EXPECTATIONS[Index].Name+': what the outside sees is the external address of the nat, '+
             'not the inside one');

       if not Check(NAT.ExternalAddressOf(Inside,PeerA,ExternalForA),
                    EXPECTATIONS[Index].Name+': a mapping exists once something has gone out') then begin
        exit;
       end;

       // The same inside socket to a second peer, which is where the mapping behavior parts ways
       Deliver(InsideSocket,PeerB,SocketB,SeenSource);
       Check(NAT.ExternalAddressOf(Inside,PeerB,ExternalForB),
             EXPECTATIONS[Index].Name+': and one for the second peer as well');

       Check((ExternalForA.Port=ExternalForB.Port)=EXPECTATIONS[Index].SameExternalPort,
             EXPECTATIONS[Index].Name+': the external port for a second peer has to '+
             EitherText(EXPECTATIONS[Index].SameExternalPort,'stay the same','differ')+
             ', which is what decides whether an address learned from a third party is any use');

       // The filter. First a peer nobody ever wrote to.
       Check(Deliver(SocketC,ExternalForA,InsideSocket,SeenSource)=EXPECTATIONS[Index].StrangerGetsIn,
             EXPECTATIONS[Index].Name+': a peer which was never written to has to '+
             EitherText(EXPECTATIONS[Index].StrangerGetsIn,'get in','be filtered out'));

       // Then the host which was written to, but from another port of it
       Check(Deliver(SocketAOther,ExternalForA,InsideSocket,SeenSource)=EXPECTATIONS[Index].OtherPortOfKnownHostGetsIn,
             EXPECTATIONS[Index].Name+': the known host from another port has to '+
             EitherText(EXPECTATIONS[Index].OtherPortOfKnownHostGetsIn,'get in','be filtered out')+
             ', which is the whole difference between address and port restricted');

       // And the endpoint which really was written to, which every kind has to let back in
       Check(Deliver(SocketA,ExternalForA,InsideSocket,SeenSource),
             EXPECTATIONS[Index].Name+': the endpoint which was written to always gets back in');

       // Once the mapping has expired, the way back is gone again. Waited for rather than slept
       // through: the clock underneath has a granularity of its own, and on Windows that can be a
       // whole timer tick, so a fixed sleep of a few milliseconds need not move it at all. It did
       // not, which is how this test failed under wine while passing on Linux.
       NAT.MappingTimeoutMilliseconds:=1;
       StartTime:=Instance.Time;
       repeat
        Sleep(5);
       until (not NAT.ExternalAddressOf(Inside,PeerA,ExpiredProbe)) or
             (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=2000);

       if not Check(not NAT.ExternalAddressOf(Inside,PeerA,ExpiredProbe),
                    EXPECTATIONS[Index].Name+': the mapping is gone once its timeout has passed') then begin
        exit;
       end;
       Check(not Deliver(SocketA,ExternalForA,InsideSocket,SeenSource),
             EXPECTATIONS[Index].Name+': an expired mapping closes the way back in, which is what '+
             'makes a rebinding happen at all');
       CheckAtLeastInt64(NAT.CountExpiredMappings,1,
                         EXPECTATIONS[Index].Name+': and the expiry really was the reason');
       NAT.MappingTimeoutMilliseconds:=0;

      finally
       NAT.SocketDestroy(InsideSocket);
       NAT.SocketDestroy(SocketA);
       NAT.SocketDestroy(SocketB);
       NAT.SocketDestroy(SocketC);
       NAT.SocketDestroy(SocketAOther);
      end;

      Info(EXPECTATIONS[Index].Name+': translated out '+
           TRNLRawByteString(IntToStr(NAT.CountTranslatedOutgoing))+
           ', delivered in '+TRNLRawByteString(IntToStr(NAT.CountDeliveredInbound))+
           ', filtered out '+TRNLRawByteString(IntToStr(NAT.CountFilteredInbound))+
           ', expired '+TRNLRawByteString(IntToStr(NAT.CountExpiredMappings)));

     finally
      FreeAndNil(NAT);
     end;

    finally
     FreeAndNil(VirtualNetwork);
    end;
   finally
    FreeAndNil(Instance);
   end;

  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;


procedure TestSTUNClientReadsItsMappedAddressAndRejectsMalformedAnswers;
const FIRST_PORT=18400;
      REPORTED_HOST='203.0.113.7';
      REPORTED_PORT=51234;
type TExpectation=record
      Name:TRNLRawByteString;
      Behavior:TRNLTestSTUNServerBehavior;
      Succeeds:boolean;
     end;
const EXPECTATIONS:array[0..8] of TExpectation=
       ((Name:'a correct answer';                 Behavior:RNL_TEST_STUN_SERVER_CORRECT;                          Succeeds:true),
        (Name:'only a plain mapped address';      Behavior:RNL_TEST_STUN_SERVER_PLAIN_MAPPED_ADDRESS_ONLY;        Succeeds:true),
        (Name:'an unknown attribute in front';    Behavior:RNL_TEST_STUN_SERVER_UNKNOWN_ATTRIBUTE_FIRST;          Succeeds:true),
        (Name:'no answer at all';                 Behavior:RNL_TEST_STUN_SERVER_SILENT;                           Succeeds:false),
        (Name:'a foreign transaction id';         Behavior:RNL_TEST_STUN_SERVER_WRONG_TRANSACTION_ID;             Succeeds:false),
        (Name:'a wrong fingerprint';              Behavior:RNL_TEST_STUN_SERVER_WRONG_FINGERPRINT;                Succeeds:false),
        (Name:'a truncated attribute';            Behavior:RNL_TEST_STUN_SERVER_TRUNCATED_ATTRIBUTE;              Succeeds:false),
        (Name:'a length beyond the datagram';     Behavior:RNL_TEST_STUN_SERVER_ATTRIBUTE_LENGTH_BEYOND_DATAGRAM; Succeeds:false),
        (Name:'an unaligned message length';      Behavior:RNL_TEST_STUN_SERVER_UNALIGNED_MESSAGE_LENGTH;         Succeeds:false));
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Server:TRNLTestSTUNServer;
    ServerAddress,ReportedAddress:TRNLAddress;
    STUNResult:TRNLSTUNResult;
    Index:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the stun client reads its mapped address and rejects malformed answers');
 Watchdog:=TRNLTestWatchdog.Create('stun client',120000);
 try

  for Index:=Low(EXPECTATIONS) to High(EXPECTATIONS) do begin

   Instance:=TRNLInstance.Create;
   try
    Network:=TRNLVirtualNetwork.Create(Instance);
    try

     FillChar(ReportedAddress,SizeOf(TRNLAddress),#0);
     Network.AddressSetHost(ReportedAddress,REPORTED_HOST);
     ReportedAddress.Port:=REPORTED_PORT;

     Server:=TRNLTestSTUNServer.Create(Instance,
                                       Network,
                                       FIRST_PORT+Index,
                                       EXPECTATIONS[Index].Behavior,
                                       ReportedAddress);
     try

      FillChar(ServerAddress,SizeOf(TRNLAddress),#0);
      Network.AddressSetHost(ServerAddress,'127.0.0.1');
      ServerAddress.Port:=FIRST_PORT+Index;

      // A short deadline and a single attempt, because a rejected answer means waiting the deadline
      // out; there is nothing else to wait for
      STUNResult:=TRNLSTUNClient.Query(Instance,Network,ServerAddress,RNL_IPV4,300,1);

      Info(EXPECTATIONS[Index].Name+': success '+
           TRNLRawByteString(BoolToStr(STUNResult.Success,true))+
           ', requests seen by the server '+TRNLRawByteString(IntToStr(Server.CountRequests)));

      Check(STUNResult.Success=EXPECTATIONS[Index].Succeeds,
            EXPECTATIONS[Index].Name+' has to '+
            EitherText(EXPECTATIONS[Index].Succeeds,'be accepted','be rejected'));

      // The request has to have arrived in every single case, otherwise a rejection would only be
      // proving that nothing ever happened
      CheckAtLeastInt64(Server.CountRequests,1,
                        'and the request has to have reached the server at all');

      if EXPECTATIONS[Index].Succeeds then begin
       Check(STUNResult.MappedAddress.Host.Equals(ReportedAddress.Host) and
             (STUNResult.MappedAddress.Port=REPORTED_PORT),
             'and the address it reports has to be the one the server put into the answer, '+
             'obfuscated or plain');
      end;

     finally
      FreeAndNil(Server);
     end;

    finally
     FreeAndNil(Network);
    end;
   finally
    FreeAndNil(Instance);
   end;

  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestHostBringsUpTheExpectedSockets;
const FIRST_PORT=18380;
type TExpectation=record
      Name:TRNLRawByteString;
      Mode:TRNLHostAddressFamilyWorkMode;
      CountSockets:TRNLSizeInt;
     end;
const EXPECTATIONS:array[0..4] of TExpectation=
       ((Name:'ipv4 only';    Mode:RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY;     CountSockets:1),
        (Name:'ipv6 only';    Mode:RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV6_ONLY;     CountSockets:1),
        (Name:'ipv4 and ipv6';Mode:RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_AND_IPV6; CountSockets:2),
        (Name:'ipv4 on ipv6'; Mode:RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ON_IPV6;  CountSockets:1),
        (Name:'automatic';    Mode:RNL_HOST_ADDRESS_FAMILY_WORK_MODE_AUTOMATIC;     CountSockets:1));
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Host:TRNLHost;
    Index:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a host brings up the expected sockets for every address family work mode');
 Watchdog:=TRNLTestWatchdog.Create('socket bring up',60000);
 try

  // The sockets of a host are no longer one fixed slot per address family but a list which is built
  // up as they come. That list has to come out of every work mode with exactly what the fixed slots
  // used to hold, which is what this pins down: a dual stack mode ends up with one socket serving
  // both families, and only the mode which really wants two separate ones gets two.
  for Index:=Low(EXPECTATIONS) to High(EXPECTATIONS) do begin

   Instance:=TRNLInstance.Create;
   try
    Network:=TRNLVirtualNetwork.Create(Instance);
    try
     Host:=TRNLHost.Create(Instance,Network);
     try
      Host.Address.Host:=RNL_HOST_ANY;
      Host.Address.Port:=FIRST_PORT+Index;
      Host.Start(EXPECTATIONS[Index].Mode);

      Info(EXPECTATIONS[Index].Name+': '+TRNLRawByteString(IntToStr(Host.CountSockets))+' socket(s)');

      CheckEqualsInt64(Host.CountSockets,EXPECTATIONS[Index].CountSockets,
                       'work mode '+EXPECTATIONS[Index].Name+' has to end up with the expected '+
                       'number of sockets');

     finally
      FreeAndNil(Host);
     end;
    finally
     FreeAndNil(Network);
    end;
   finally
    FreeAndNil(Instance);
   end;

  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// Reports one vector as one check of this suite. Without it the whole of the cryptography counted as
// a single check, and the summary line at the end said the same number for five stages running while
// the number of vectors behind it nearly doubled - which made the one figure a human actually reads
// say nothing about what had grown.
procedure ReportCryptographySelfTest(const aName:TRNLRawByteString;const aSucceeded:boolean);
begin
 Check(aSucceeded,'cryptographic self test: '+aName);
end;

// One test per group rather than one for the whole of the cryptography. With 383 vectors behind a
// single name, that one test carried eight times the checks of the next largest and the summary
// line said more about it than about everything else together.
//
// The group list lives in RNL and not here, and SelfTestCryptography is defined as running every
// group in order - so a primitive added to one list cannot be missing from the other.
procedure TestCryptographySelfTestsPass;
const NAMES:array[TRNLCryptographySelfTestGroup] of TRNLRawByteString=
       (
        'the checksum vectors pass',
        'the curve25519 vectors pass',
        'the nist curve vectors pass',
        'the rsa vectors pass',
        'the certificate parsing and chain vectors pass',
        'the cipher vectors pass',
        'the hash and mac vectors pass',
        'the key derivation vectors pass',
        'the encoding and credential vectors pass',
        'the record layer vectors pass',
        'the url and http framing vectors pass'
       );
      // Every group has to carry something. A group which quietly stopped running anything would
      // otherwise look exactly like one which passed: no failure reported, and every check simply
      // absent.
      MINIMUM_PER_GROUP=2;
var Group:TRNLCryptographySelfTestGroup;
    Succeeded:boolean;
    CountChecks,CountFailures:TRNLSizeInt;
begin

 // The whole report goes to standard output on the way, which is a lot of lines. These run first
 // for that reason, so the noise stays in one place, and they are worth having: until this call
 // existed nothing in RNL ever ran these vectors, so the primitives everything else here relies on
 // were entirely unverified.
 for Group:=Low(TRNLCryptographySelfTestGroup) to High(TRNLCryptographySelfTestGroup) do begin

  TestBegin(NAMES[Group]);
  try

   Succeeded:=TRNLInstance.SelfTestCryptographyGroup(Group,CountChecks,CountFailures,
                                                     ReportCryptographySelfTest);

   Info(TRNLRawByteString(IntToStr(CountChecks))+' published vector(s) checked, '+
        TRNLRawByteString(IntToStr(CountFailures))+' failed');

   CheckAtLeastInt64(CountChecks,MINIMUM_PER_GROUP,
                     'the group has to have actually run its vectors, not merely not failed any');

   Check(Succeeded,'every vector in the group has to come out right');

  finally
   TestEnd;
  end;

 end;

end;

procedure TestRemoteLongTermPublicKeyIsVisibleAndPinnable;
const SERVER_PORT=18360;
      CLIENT_PORT=18361;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Server,Client:TRNLHost;
    ServerAddress:TRNLAddress;
    Event:TRNLHostEvent;
    Peer:TRNLPeer;
    ExpectedKey,WrongKey:TRNLKey;
    StartTime:TRNLTime;
    Approved,Denied,SawIdentity:boolean;
    ObservedKey:TRNLKey;
    Watchdog:TRNLTestWatchdog;

 // Connects once with the given expectation and reports what came of it
 procedure RunScenario(const aExpectedKey:PRNLKey;out aApproved,aDenied,aSawIdentity:boolean;
                       out aObservedKey:TRNLKey);
 begin
  aApproved:=false;
  aDenied:=false;
  aSawIdentity:=false;
  FillChar(aObservedKey,SizeOf(TRNLKey),#0);
  Peer:=Client.Connect(ServerAddress,1,0,nil,nil,aExpectedKey);
  if not assigned(Peer) then begin
   exit;
  end;
  Peer.IncRef;
  try
   StartTime:=Instance.Time;
   Event.Initialize;
   try
    repeat
     while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
      Event.Free;
     end;
     Event.Free;
     while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
      case Event.Type_ of
       RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
        aApproved:=true;
        if assigned(Event.Peer) then begin
         aObservedKey:=Event.Peer.RemoteLongTermPublicKey;
         aSawIdentity:=true;
        end;
       end;
       RNL_HOST_EVENT_TYPE_PEER_DENIAL:begin
        aDenied:=true;
       end;
       else begin
       end;
      end;
      Event.Free;
     end;
     Event.Free;
     Sleep(1);
    until aApproved or aDenied or (TRNLTime.RelativeDifference(Instance.Time,StartTime)>=2500);
   finally
    Event.Free;
   end;
  finally
   Peer.Disconnect;
   Peer.DecRef;
  end;
 end;

begin

 TestBegin('the remote long term public key is visible and can be pinned');
 Watchdog:=TRNLTestWatchdog.Create('long term key pinning',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    Server:=TRNLHost.Create(Instance,Network);
    try
     Server.Address.Host:=RNL_HOST_ANY;
     Server.Address.Port:=SERVER_PORT;
     Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     Client:=TRNLHost.Create(Instance,Network);
     try
      Client.Address.Host:=RNL_HOST_ANY;
      Client.Address.Port:=CLIENT_PORT;
      Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      Network.AddressSetHost(ServerAddress,'127.0.0.1');
      ServerAddress.Port:=SERVER_PORT;

      // Every host generates a fresh key pair unless the application sets one, so the server's own
      // public key is what a client would have to be told out of band
      ExpectedKey:=Server.LongTermPublicKey;
      WrongKey:=ExpectedKey;
      WrongKey.ui8[0]:=WrongKey.ui8[0] xor $ff;

      // Without any expectation, which is how everything behaved before, and the identity has to be
      // observable all the same
      RunScenario(nil,Approved,Denied,SawIdentity,ObservedKey);

      Check(Approved,'a connection without any expectation still comes up');

      Check(SawIdentity,'and the peer of the approval event carries the identity of the counter side');

      Check(TRNLMemory.SecureIsEqual(ObservedKey,ExpectedKey,SizeOf(TRNLKey)),
            'which is the long term public key of the server, so an application can log it or '+
            'remember it without any further help');

      // Pinned to the right key
      RunScenario(@ExpectedKey,Approved,Denied,SawIdentity,ObservedKey);

      Check(Approved,'pinning to the key the server really holds changes nothing about the outcome');

      // Pinned to a key nobody holds
      RunScenario(@WrongKey,Approved,Denied,SawIdentity,ObservedKey);

      Info('rejected long term public keys: '+
           TRNLRawByteString(IntToStr(Client.TotalRejectedRemoteLongTermPublicKeys)));

      Check(not Approved,'pinning to a different key does not let the connection come up');

      CheckAtLeastInt64(Client.TotalRejectedRemoteLongTermPublicKeys,1,
                        'and the reason is the identity check, not a timeout somewhere else');

     finally
      FreeAndNil(Client);
     end;
    finally
     FreeAndNil(Server);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestTranscriptBindingDowngrade;
const FIRST_PORT=18340;
var PortOffset:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;

 procedure RunScenario(const aMode:TRNLProtocolTranscriptBindingMode;
                       out aConnected,aBound:boolean);
 var Instance:TRNLInstance;
     VirtualNetwork:TRNLVirtualNetwork;
     FaultInjector:TRNLNetworkFaultInjector;
     HostPair:TRNLTestHostPair;
     Probe:TRNLProtocolHandshakePacketConnectionRequest;
     OlderVersion:TRNLUInt64;
 begin
  aConnected:=false;
  aBound:=false;
  OlderVersion:=TRNLEndianness.HostToLittleEndian64(RNL_PROTOCOL_VERSION);
  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try
     // Exactly the downgrade: the version travels in clear in the very first datagram, so anything
     // on the path can put it back to the older one
     FaultInjector.RewriteOutgoingHandshakeField(HandshakePacketType(RNL_PROTOCOL_HANDSHAKE_PACKET_TYPE_CONNECTION_REQUEST),
                                                 HandshakeFieldOffset(Probe,Probe.Header.ProtocolVersion),
                                                 OlderVersion,
                                                 SizeOf(OlderVersion));
     HostPair:=TRNLTestHostPair.Create(Instance,
                                       FaultInjector,
                                       FIRST_PORT+(PortOffset*2),
                                       FIRST_PORT+(PortOffset*2)+1);
     try
      HostPair.Client.TranscriptBindingMode:=aMode;
      HostPair.Server.TranscriptBindingMode:=aMode;
      if aMode=RNL_PROTOCOL_TRANSCRIPT_BINDING_ALLOWED then begin
       aConnected:=HostPair.Connect(5000);
      end else begin
       aConnected:=HostPair.Connect(2000);
      end;
      if aConnected and assigned(HostPair.ClientPeer) then begin
       aBound:=HostPair.ClientPeer.TranscriptBinding;
      end;
     finally
      FreeAndNil(HostPair);
     end;
    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;
  inc(PortOffset);
 end;

var Connected,Bound:boolean;
begin

 TestBegin('a protocol version downgrade is only possible where it is documented to be');
 Watchdog:=TRNLTestWatchdog.Create('transcript binding downgrade',120000);
 try

  PortOffset:=0;

  RunScenario(RNL_PROTOCOL_TRANSCRIPT_BINDING_ALLOWED,Connected,Bound);

  Info('version rewritten downwards, both allowed: connected '+
       TRNLRawByteString(BoolToStr(Connected,true))+
       ', bound '+TRNLRawByteString(BoolToStr(Bound,true)));

  // Held down on purpose. This is not the behavior anybody wants, it is the price of speaking two
  // versions at once, and it cannot be fixed from inside that mode: the fallback has no transcript
  // to bind the version field to. The test exists so that it stays a known property rather than
  // turning into a surprise.
  Check(Connected,'in allowed the connection still comes up, since falling back is the whole point '+
                  'of that mode');

  Check(not Bound,'and it comes up unbound, which is the documented downgrade: whoever can rewrite '+
                  'the version decides that the cleartext fields go unprotected');

  RunScenario(RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED,Connected,Bound);

  Info('version rewritten downwards, both required: connected '+
       TRNLRawByteString(BoolToStr(Connected,true)));

  Check(not Connected,'in required the same rewrite achieves nothing but preventing the connection, '+
                      'and preventing it was possible all along');

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

function TranscriptBindingModeName(const aMode:TRNLProtocolTranscriptBindingMode):TRNLRawByteString;
begin
 case aMode of
  RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF:begin
   result:='off';
  end;
  RNL_PROTOCOL_TRANSCRIPT_BINDING_ALLOWED:begin
   result:='allowed';
  end;
  else begin
   result:='required';
  end;
 end;
end;

procedure TestTranscriptBindingInteroperabilityMatrix;
const MODES:array[0..2] of TRNLProtocolTranscriptBindingMode=
       (RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF,
        RNL_PROTOCOL_TRANSCRIPT_BINDING_ALLOWED,
        RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED);
      FIRST_PORT=18300;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    ClientIndex,ServerIndex,PortOffset:TRNLSizeInt;
    Connected,ExpectConnected,Bound,ExpectBound:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the transcript binding modes interoperate as documented');
 Watchdog:=TRNLTestWatchdog.Create('transcript binding matrix',180000);
 try

  PortOffset:=0;

  for ClientIndex:=Low(MODES) to High(MODES) do begin
   for ServerIndex:=Low(MODES) to High(MODES) do begin

    // Only a pairing where one side insists on a version the other refuses can fail. REQUIRED
    // turns the older version away, and OFF does not know the newer one, so those two never meet.
    ExpectConnected:=not (((MODES[ClientIndex]=RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF) and
                           (MODES[ServerIndex]=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED)) or
                          ((MODES[ClientIndex]=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED) and
                           (MODES[ServerIndex]=RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF)));

    // Bound whenever both sides can speak the newer version, which is exactly when neither of
    // them is OFF
    ExpectBound:=ExpectConnected and
                 (MODES[ClientIndex]<>RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF) and
                 (MODES[ServerIndex]<>RNL_PROTOCOL_TRANSCRIPT_BINDING_OFF);

    Connected:=false;
    Bound:=false;

    Instance:=TRNLInstance.Create;
    try
     Network:=TRNLVirtualNetwork.Create(Instance);
     try
      HostPair:=TRNLTestHostPair.Create(Instance,
                                        Network,
                                        FIRST_PORT+(PortOffset*2),
                                        FIRST_PORT+(PortOffset*2)+1);
      try

       HostPair.Client.TranscriptBindingMode:=MODES[ClientIndex];
       HostPair.Server.TranscriptBindingMode:=MODES[ServerIndex];

       // A pairing which cannot work shows that by staying silent, so it only gets a short
       // deadline; there is nothing to wait for. The successful ones get room for the 500 ms
       // fallback which ALLOWED against OFF needs.
       if ExpectConnected then begin
        Connected:=HostPair.Connect(5000);
       end else begin
        Connected:=HostPair.Connect(1500);
       end;

       if Connected and assigned(HostPair.ClientPeer) then begin
        Bound:=HostPair.ClientPeer.TranscriptBinding;
       end;

      finally
       FreeAndNil(HostPair);
      end;
     finally
      FreeAndNil(Network);
     end;
    finally
     FreeAndNil(Instance);
    end;

    Info('client '+TranscriptBindingModeName(MODES[ClientIndex])+
         ' to server '+TranscriptBindingModeName(MODES[ServerIndex])+
         ': connected '+TRNLRawByteString(BoolToStr(Connected,true))+
         ', bound '+TRNLRawByteString(BoolToStr(Bound,true)));

    Check(Connected=ExpectConnected,
          'client '+TranscriptBindingModeName(MODES[ClientIndex])+
          ' to server '+TranscriptBindingModeName(MODES[ServerIndex])+
          ' has to '+EitherText(ExpectConnected,'connect','be refused'));

    Check(Bound=ExpectBound,
          'and it has to end up '+EitherText(ExpectBound,'bound','unbound'));

    inc(PortOffset);

   end;
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestHandshakeFieldRewritingKeepsThePacketChecksumValid;
var Instance:TRNLInstance;
    VirtualNetwork:TRNLVirtualNetwork;
    FaultInjector:TRNLNetworkFaultInjector;
    HostPair:TRNLTestHostPair;
    Probe:TRNLProtocolHandshakePacketConnectionRequest;
    Filler:array[0..15] of TRNLUInt8;
    Index:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('handshake field rewriting keeps the packet checksum valid');
 Watchdog:=TRNLTestWatchdog.Create('handshake field rewriting',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   VirtualNetwork:=TRNLVirtualNetwork.Create(Instance);
   try
    FaultInjector:=TRNLNetworkFaultInjector.Create(Instance,VirtualNetwork);
    try

     for Index:=Low(Filler) to High(Filler) do begin
      Filler[Index]:=TRNLUInt8($a5);
     end;

     // The connection token is the one field which can be changed without changing any meaning:
     // token checking is off by default, so nothing looks at it. What it does change is the bytes
     // of the datagram, and therefore its checksum. If the injector did not repair that, the
     // counter side would discard every single connection request and the handshake below could
     // not possibly succeed.
     FaultInjector.RewriteOutgoingHandshakeField(HandshakePacketType(RNL_PROTOCOL_HANDSHAKE_PACKET_TYPE_CONNECTION_REQUEST),
                                                 HandshakeFieldOffset(Probe,Probe.ConnectionToken),
                                                 Filler,
                                                 SizeOf(Filler));

     HostPair:=TRNLTestHostPair.Create(Instance,FaultInjector);
     try

      Check(HostPair.Connect,'the handshake must still complete while a field is being rewritten, '+
                             'which it can only do if the checksum was recomputed');

      Info('handshake packets rewritten: '+
           TRNLRawByteString(IntToStr(FaultInjector.CountRewrittenHandshakePackets)));

      CheckAtLeastInt64(FaultInjector.CountRewrittenHandshakePackets,1,
                        'and at least one packet has to have been rewritten at all, otherwise '+
                        'the assertion above holds for the wrong reason');

     finally
      FreeAndNil(HostPair);
     end;

    finally
     FreeAndNil(FaultInjector);
    end;
   finally
    FreeAndNil(VirtualNetwork);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestBandwidthRateLimiterHonorsItsPeriodLength;
const MAXIMUM_PER_PERIOD=100000;
      PERIOD_LENGTH=1000;
      CHUNK=1000;
var RateLimiter:TRNLBandwidthRateLimiter;
    Index,CountAllowedInFirstPeriod,CountAllowedAfterPeriodEnd:TRNLSizeInt;
    Time:TRNLTime;
begin

 TestBegin('the bandwidth rate limiter honors its period length');
 try

  // The maximum per period and the length of a period must differ here. They are two entirely
  // different quantities, an amount and a duration, and equal values would hide any confusion
  // between the two, which is exactly what this test is about.
  RateLimiter.Setup(MAXIMUM_PER_PERIOD,PERIOD_LENGTH);

  // Any point in time will do, the limiter only ever looks at differences
  Time:=1000000;
  RateLimiter.Reset(Time);

  CountAllowedInFirstPeriod:=0;
  for Index:=1 to (MAXIMUM_PER_PERIOD div CHUNK)+1 do begin
   if RateLimiter.CanProceed(CHUNK,Time) then begin
    RateLimiter.AddAmount(CHUNK,Time);
    inc(CountAllowedInFirstPeriod);
   end;
  end;

  CheckEqualsInt64(CountAllowedInFirstPeriod,MAXIMUM_PER_PERIOD div CHUNK,
                   'the budget of a single period has to be exactly the configured maximum, so '+
                   'one attempt beyond it must be refused');

  // One period length plus a millisecond later the whole budget has to be available again. This
  // is the assertion that matters, because it is the only one which can tell a period measured
  // in milliseconds apart from a period whose length was taken from the amount instead.
  Time:=Time+(PERIOD_LENGTH+1);

  CountAllowedAfterPeriodEnd:=0;
  for Index:=1 to MAXIMUM_PER_PERIOD div CHUNK do begin
   if RateLimiter.CanProceed(CHUNK,Time) then begin
    RateLimiter.AddAmount(CHUNK,Time);
    inc(CountAllowedAfterPeriodEnd);
   end;
  end;

  Info('allowed in the first period: '+TRNLRawByteString(IntToStr(CountAllowedInFirstPeriod))+
       ', allowed '+TRNLRawByteString(IntToStr(PERIOD_LENGTH+1))+' ms later: '+
       TRNLRawByteString(IntToStr(CountAllowedAfterPeriodEnd)));

  CheckEqualsInt64(CountAllowedAfterPeriodEnd,MAXIMUM_PER_PERIOD div CHUNK,
                   'and once the period length has elapsed the full budget has to be available '+
                   'again, otherwise the period lasts as long as there are units in it and the '+
                   'effective rate becomes one unit per millisecond regardless of the limit');

 finally
  TestEnd;
 end;

end;

procedure TestBandwidthLimitedHostKeepsSendingAfterTheFirstPeriod;
const OUTGOING_BANDWIDTH_LIMIT_BITS=400000;      // 50000 bytes per second
      MESSAGE_SIZE=1000;
      COUNT_MESSAGES=600;
      FIRST_STRETCH_MILLISECONDS=1200;
      SECOND_STRETCH_MILLISECONDS=1500;
      MINIMUM_BYTES_AFTER_FIRST_STRETCH=20000;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    BytesAfterFirstStretch,BytesAtEnd:TRNLUInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a bandwidth limited host keeps sending after its first period');
 Watchdog:=TRNLTestWatchdog.Create('bandwidth limited sending',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    HostPair:=TRNLTestHostPair.Create(Instance,Network,18272,18273);
    try

     if not Check(HostPair.Connect,'the host pair has to connect') then begin
      exit;
     end;

     // Deliberately set after the handshake, so that the handshake itself is never subject to
     // the limit and only the payload transfer below is being measured
     HostPair.Client.OutgoingBandwidthLimit:=OUTGOING_BANDWIDTH_LIMIT_BITS;

     for Index:=1 to COUNT_MESSAGES do begin
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,MESSAGE_SIZE));
     end;

     // Measured at the socket, on purpose, and not in delivered messages. A limit this low holds
     // the bulk of the datagrams back, and on an ordered reliable channel the next message can
     // only be handed to the application once the earliest missing one has arrived. Delivered
     // messages therefore say very little about whether the sender is still sending at all, which
     // is the only thing this test is about.
     if not Check(HostPair.Pump(FIRST_STRETCH_MILLISECONDS),
                  'no host service error while the first budget is being spent') then begin
      exit;
     end;
     BytesAfterFirstStretch:=HostPair.Server.TotalReceivedData;

     if not Check(HostPair.Pump(SECOND_STRETCH_MILLISECONDS),
                  'and none afterwards either') then begin
      exit;
     end;
     BytesAtEnd:=HostPair.Server.TotalReceivedData;

     Info('limit '+TRNLRawByteString(IntToStr(OUTGOING_BANDWIDTH_LIMIT_BITS))+' bit/s, bytes '+
          'arrived after '+TRNLRawByteString(IntToStr(FIRST_STRETCH_MILLISECONDS))+' ms: '+
          TRNLRawByteString(IntToStr(BytesAfterFirstStretch))+', after a further '+
          TRNLRawByteString(IntToStr(SECOND_STRETCH_MILLISECONDS))+' ms: '+
          TRNLRawByteString(IntToStr(BytesAtEnd)));

     CheckAtLeastInt64(BytesAfterFirstStretch,1,
                       'something has to arrive during the first budget at all, otherwise the '+
                       'measurement below says nothing');

     // The first budget is not the interesting part, a limiter with a far too long period spends
     // that one just as quickly. What matters is whether the budget ever comes back. With a
     // period whose length was taken from the amount instead of from the period length, sending
     // stops dead once the first budget is spent and this difference stays at exactly zero.
     CheckAtLeastInt64(TRNLInt64(BytesAtEnd-BytesAfterFirstStretch),MINIMUM_BYTES_AFTER_FIRST_STRETCH,
                       'and sending has to carry on across period boundaries instead of stopping '+
                       'once the first budget is spent');

    finally
     FreeAndNil(HostPair);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// Services the bottleneck for the given stretch of wall clock time and counts what came out of it at
// the far end. Receive is what drives the release of due datagrams, so draining and counting are the
// same loop here
function BottleneckDrain(const aBottleneck:TRNLTestNetworkBottleneck;
                         const aInstance:TRNLInstance;
                         const aSocket:TRNLSocket;
                         const aMilliseconds:TRNLUInt64):TRNLSizeInt;
var Deadline:TRNLTime;
    FromAddress:TRNLAddress;
    Buffer:array[0..2047] of TRNLUInt8;
begin
 result:=0;
 Deadline:=aInstance.Time+aMilliseconds;
 while aInstance.Time<Deadline do begin
  if aBottleneck.Receive(aSocket,@FromAddress,Buffer,SizeOf(Buffer),RNL_IPV4)>0 then begin
   inc(result);
  end else begin
   Sleep(1);
  end;
 end;
end;

procedure TestBottleneckSimulatorQueuesDelaysAndDrops;
const DRAIN_RATE_BYTES_PER_SECOND=10000;
      // So that one datagram occupies the link for exactly 50 ms, which makes every expected delay
      // below a plain multiple and not an approximation
      DATAGRAM_SIZE=500;
      QUEUE_DEPTH_MILLISECONDS=200;
      QUEUE_DEPTH_BYTES=1200;
      BURST=24;
      EXPECTED_QUEUED_BY_TIME=4;
      EXPECTED_QUEUED_BY_BYTES=2;
      PACED_COUNT=5;
      PACED_GAP_MILLISECONDS=70;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Bottleneck:TRNLTestNetworkBottleneck;
    SenderSocket,TimeBoundedSocket,ByteBoundedSocket:TRNLSocket;
    SenderAddress,TimeBoundedAddress,ByteBoundedAddress:TRNLAddress;
    TimeBoundedLink,ByteBoundedLink:TRNLSizeInt;
    Index,CountSendsReported,CountArrived:TRNLSizeInt;
    Payload:array[0..DATAGRAM_SIZE-1] of TRNLUInt8;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the bottleneck simulator queues, delays and drops as configured');
 Watchdog:=TRNLTestWatchdog.Create('bottleneck simulator',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    Bottleneck:=TRNLTestNetworkBottleneck.Create(Instance,Network);
    try

     SenderSocket:=Bottleneck.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
     TimeBoundedSocket:=Bottleneck.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
     ByteBoundedSocket:=Bottleneck.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);

     if not Check((SenderSocket<>RNL_SOCKET_NULL) and
                  (TimeBoundedSocket<>RNL_SOCKET_NULL) and
                  (ByteBoundedSocket<>RNL_SOCKET_NULL),
                  'the three virtual sockets have to be creatable') then begin
      exit;
     end;

     Bottleneck.AddressSetHost(SenderAddress,'127.0.0.1');
     SenderAddress.Port:=19201;
     Bottleneck.AddressSetHost(TimeBoundedAddress,'127.0.0.1');
     TimeBoundedAddress.Port:=19202;
     Bottleneck.AddressSetHost(ByteBoundedAddress,'127.0.0.1');
     ByteBoundedAddress.Port:=19203;

     if not Check(Bottleneck.SocketBind(SenderSocket,@SenderAddress,RNL_IPV4) and
                  Bottleneck.SocketBind(TimeBoundedSocket,@TimeBoundedAddress,RNL_IPV4) and
                  Bottleneck.SocketBind(ByteBoundedSocket,@ByteBoundedAddress,RNL_IPV4),
                  'and bindable') then begin
      exit;
     end;

     for Index:=0 to DATAGRAM_SIZE-1 do begin
      Payload[Index]:=TRNLUInt8(Index and $ff);
     end;

     TimeBoundedLink:=Bottleneck.AddLink(TimeBoundedAddress,DRAIN_RATE_BYTES_PER_SECOND,0,QUEUE_DEPTH_MILLISECONDS);
     ByteBoundedLink:=Bottleneck.AddLink(ByteBoundedAddress,DRAIN_RATE_BYTES_PER_SECOND,QUEUE_DEPTH_BYTES,0);

     if not Check((TimeBoundedLink>=0) and (ByteBoundedLink>=0) and (Bottleneck.LinkCount=2),
                  'two links have to be configurable') then begin
      exit;
     end;

     // ---- Above the drain rate, queue bounded in time ----

     CountSendsReported:=0;
     for Index:=1 to BURST do begin
      if Bottleneck.Send(SenderSocket,@TimeBoundedAddress,Payload,DATAGRAM_SIZE,RNL_IPV4)=DATAGRAM_SIZE then begin
       inc(CountSendsReported);
      end;
     end;

     Info('burst of '+TRNLRawByteString(IntToStr(BURST))+' datagrams of '+
          TRNLRawByteString(IntToStr(DATAGRAM_SIZE))+' bytes into a link of '+
          TRNLRawByteString(IntToStr(DRAIN_RATE_BYTES_PER_SECOND))+' bytes per second: queued '+
          TRNLRawByteString(IntToStr(Bottleneck.LinkQueuedDatagrams(TimeBoundedLink)))+', dropped '+
          TRNLRawByteString(IntToStr(Bottleneck.LinkDroppedDatagrams(TimeBoundedLink)))+
          ', peak queueing delay '+
          TRNLRawByteString(IntToStr(Bottleneck.LinkPeakQueueDelayMilliseconds(TimeBoundedLink)))+' ms');

     // The whole point of a bottleneck: it discards downstream, so the sender sees nothing of it
     CheckEqualsInt64(CountSendsReported,BURST,
                      'every send has to be reported as successful, because a datagram discarded '+
                      'downstream is indistinguishable from one handed to the network');

     // At 50 ms of link time each, the fifth datagram would have to wait 250 ms, which is past the
     // configured depth of 200 ms, so exactly four fit
     CheckEqualsInt64(Bottleneck.LinkQueuedDatagrams(TimeBoundedLink),EXPECTED_QUEUED_BY_TIME,
                      'a queue bounded to 200 ms takes exactly four datagrams of 50 ms link time '+
                      'each');

     CheckEqualsInt64(Bottleneck.LinkDroppedDatagrams(TimeBoundedLink),BURST-EXPECTED_QUEUED_BY_TIME,
                      'and drops the rest at the tail');

     CheckEqualsInt64(Bottleneck.LinkPeakQueueDelayMilliseconds(TimeBoundedLink),
                      EXPECTED_QUEUED_BY_TIME*(1000*DATAGRAM_SIZE div DRAIN_RATE_BYTES_PER_SECOND),
                      'and the delay it imposes rises by one service time per queued datagram');

     CountArrived:=BottleneckDrain(Bottleneck,Instance,TimeBoundedSocket,500);

     Info('drained after 500 ms: '+TRNLRawByteString(IntToStr(CountArrived))+' arrived, delivered '+
          TRNLRawByteString(IntToStr(Bottleneck.LinkDeliveredDatagrams(TimeBoundedLink)))+
          ', still queued '+
          TRNLRawByteString(IntToStr(Bottleneck.LinkCurrentQueueBytes(TimeBoundedLink)))+' bytes');

     CheckEqualsInt64(CountArrived,EXPECTED_QUEUED_BY_TIME,
                      'everything which was queued rather than dropped has to come out at the far '+
                      'end');

     CheckEqualsInt64(Bottleneck.LinkCurrentQueueBytes(TimeBoundedLink),0,
                      'and the queue has to be empty afterwards');

     // ---- Below the drain rate ----

     Bottleneck.ResetCounters;

     for Index:=1 to PACED_COUNT do begin
      Bottleneck.Send(SenderSocket,@TimeBoundedAddress,Payload,DATAGRAM_SIZE,RNL_IPV4);
      BottleneckDrain(Bottleneck,Instance,TimeBoundedSocket,PACED_GAP_MILLISECONDS);
     end;

     Info('paced at one datagram per '+TRNLRawByteString(IntToStr(PACED_GAP_MILLISECONDS))+
          ' ms: dropped '+TRNLRawByteString(IntToStr(Bottleneck.LinkDroppedDatagrams(TimeBoundedLink)))+
          ', delivered '+TRNLRawByteString(IntToStr(Bottleneck.LinkDeliveredDatagrams(TimeBoundedLink)))+
          ', peak queueing delay '+
          TRNLRawByteString(IntToStr(Bottleneck.LinkPeakQueueDelayMilliseconds(TimeBoundedLink)))+' ms');

     CheckEqualsInt64(Bottleneck.LinkDroppedDatagrams(TimeBoundedLink),0,
                      'a sending rate below the drain rate must not lose anything');

     CheckEqualsInt64(Bottleneck.LinkDeliveredDatagrams(TimeBoundedLink),PACED_COUNT,
                      'and everything has to arrive');

     // Never more than the one service time of the datagram itself, because the link is always idle
     // again by the time the next one shows up. That difference to the burst above is the whole
     // signal a delay based controller works with
     CheckAtMostInt64(Bottleneck.LinkPeakQueueDelayMilliseconds(TimeBoundedLink),
                      1000*DATAGRAM_SIZE div DRAIN_RATE_BYTES_PER_SECOND,
                      'and the queueing delay has to stay at the service time of a single datagram');

     // ---- Above the drain rate, queue bounded in bytes ----

     for Index:=1 to BURST do begin
      Bottleneck.Send(SenderSocket,@ByteBoundedAddress,Payload,DATAGRAM_SIZE,RNL_IPV4);
     end;

     Info('the same burst into a queue bounded to '+TRNLRawByteString(IntToStr(QUEUE_DEPTH_BYTES))+
          ' bytes: queued '+TRNLRawByteString(IntToStr(Bottleneck.LinkQueuedDatagrams(ByteBoundedLink)))+
          ', dropped '+TRNLRawByteString(IntToStr(Bottleneck.LinkDroppedDatagrams(ByteBoundedLink))));

     // Two of 500 bytes fit into 1200, a third one would make 1500
     CheckEqualsInt64(Bottleneck.LinkQueuedDatagrams(ByteBoundedLink),EXPECTED_QUEUED_BY_BYTES,
                      'a queue bounded in bytes takes as many datagrams as fit into it');

     CheckEqualsInt64(Bottleneck.LinkDroppedDatagrams(ByteBoundedLink),BURST-EXPECTED_QUEUED_BY_BYTES,
                      'and drops the rest');

     CountArrived:=BottleneckDrain(Bottleneck,Instance,ByteBoundedSocket,300);

     CheckEqualsInt64(CountArrived,EXPECTED_QUEUED_BY_BYTES,
                      'and hands over what it took');

     // ---- Cross traffic takes half of the capacity ----

     Bottleneck.ResetCounters;
     Bottleneck.SetCrossTraffic(TimeBoundedLink,DRAIN_RATE_BYTES_PER_SECOND div 2);

     CheckEqualsInt64(Bottleneck.LinkEffectiveDrainRate(TimeBoundedLink),DRAIN_RATE_BYTES_PER_SECOND div 2,
                      'cross traffic has to take its share off the drain rate');

     Bottleneck.Send(SenderSocket,@TimeBoundedAddress,Payload,DATAGRAM_SIZE,RNL_IPV4);

     Info('with cross traffic at half the rate, a single datagram on an idle link waits '+
          TRNLRawByteString(IntToStr(Bottleneck.LinkLastQueueDelayMilliseconds(TimeBoundedLink)))+' ms');

     // Half the capacity means twice the service time, and that on an otherwise idle link
     CheckEqualsInt64(Bottleneck.LinkLastQueueDelayMilliseconds(TimeBoundedLink),
                      2*(1000*DATAGRAM_SIZE div DRAIN_RATE_BYTES_PER_SECOND),
                      'so that the same datagram occupies the link for twice as long');

     BottleneckDrain(Bottleneck,Instance,TimeBoundedSocket,200);

    finally
     FreeAndNil(Bottleneck);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// Asks the discovery server once and returns what its answer carried as metadata. Built by hand and
// sent as a unicast rather than through TRNLDiscoveryClient, because that one browses by multicast and
// TRNLVirtualNetwork delivers to exactly one matching address - it has no broadcast at all. The server
// binds to RNL_HOST_ANY, which the virtual network maps to 127.0.0.1, so it is reachable directly and
// the whole answer path including the metadata is still the real one
function AskDiscoveryServer(const aNetwork:TRNLNetwork;
                            const aInstance:TRNLInstance;
                            const aServerPort:TRNLUInt16;
                            const aServiceID:TRNLDiscoveryServiceID;
                            const aClientPort:TRNLUInt16;
                            out aMeta:TRNLDiscoveryMeta;
                            out aStep:TRNLRawByteString):boolean;
const TIMEOUT_MILLISECONDS=3000;
      RETRY_MILLISECONDS=50;
      // Spelled out rather than taken from RNL, and not only because they live in its implementation
      // section: a test which reuses the constant it is checking against would stay green if that
      // constant changed, and these eight bytes are part of a format other implementations match
      REQUEST_SIGNATURE:TRNLDiscoverySignature='RNLDR';
      ANSWER_SIGNATURE:TRNLDiscoverySignature='RNLDA';
var Socket:TRNLSocket;
    ClientAddress,ServerAddress,FromAddress:TRNLAddress;
    Request:TRNLDiscoveryRequestPacket;
    Answer:TRNLDiscoveryAnswerPacket;
    Deadline,NextRequest:TRNLTime;
    Received:TRNLSizeInt;
begin

 result:=false;
 aMeta:='';
 aStep:='socket';

 Socket:=aNetwork.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV4);
 if Socket=RNL_SOCKET_NULL then begin
  exit;
 end;
 try

  // Zeroed, because these are local records and the virtual network compares a whole TRNLAddress,
  // scope id included, when it looks for the socket a datagram is addressed to. A stale scope id from
  // the stack is enough to make every request vanish without a trace
  FillChar(ClientAddress,SizeOf(ClientAddress),#0);
  aNetwork.AddressSetHost(ClientAddress,'127.0.0.1');
  ClientAddress.Port:=aClientPort;

  aStep:='bind';
  if not aNetwork.SocketBind(Socket,@ClientAddress,RNL_IPV4) then begin
   exit;
  end;

  FillChar(ServerAddress,SizeOf(ServerAddress),#0);
  aNetwork.AddressSetHost(ServerAddress,'127.0.0.1');
  ServerAddress.Port:=aServerPort;

  FillChar(Request,SizeOf(Request),#0);
  Request.Signature:=REQUEST_SIGNATURE;
  Request.ServiceID:=aServiceID;
  Request.ClientVersion:=TRNLEndianness.HostToLittleEndian32(1);
  Request.ClientHost:=ClientAddress.Host;
  Request.ClientPort:=TRNLEndianness.HostToLittleEndian16(aClientPort);
  Request.Meta:='';

  // Asked again and again rather than once, because the server binds its sockets inside its own
  // thread: a request sent before that has happened reaches nobody, and there is nothing to wait on
  // from out here
  aStep:='answer';
  Deadline:=aInstance.Time+TIMEOUT_MILLISECONDS;
  NextRequest:=0;
  while aInstance.Time<Deadline do begin
   if aInstance.Time>=NextRequest then begin
    // Zero means there is nothing bound under that address yet, which is the normal state while the
    // server thread is still creating its sockets - so it is a reason to ask again, not to give up.
    // Only a negative result is an actual failure of the send itself
    if aNetwork.Send(Socket,@ServerAddress,Request,SizeOf(Request),RNL_IPV4)<0 then begin
     aStep:='send';
     exit;
    end;
    NextRequest:=aInstance.Time+RETRY_MILLISECONDS;
   end;
   FillChar(Answer,SizeOf(Answer),#0);
   Received:=aNetwork.Receive(Socket,@FromAddress,Answer,SizeOf(Answer),RNL_IPV4);
   if (Received=SizeOf(Answer)) and
      (Answer.Signature=ANSWER_SIGNATURE) and
      (Answer.ServiceID=aServiceID) then begin
    aMeta:=Answer.Meta;
    aStep:='';
    result:=true;
    exit;
   end;
   Sleep(1);
  end;

 finally
  aNetwork.SocketDestroy(Socket);
 end;

end;

procedure TestDiscoveryMetadataCanBeChangedWhileRunning;
const SERVER_PORT=18320;
      FIRST_CLIENT_PORT=18321;
      SECOND_CLIENT_PORT=18322;
      THIRD_CLIENT_PORT=18323;
      LOBBY_SERVICE_ID:TRNLRawByteString='LOBBY!';
      ERSTE_MELDUNG='seats 1/8, mode race';
      ZWEITE_MELDUNG='seats 4/8, mode race, track harbour';
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Server:TRNLDiscoveryServer;
    ServiceAddressIPv4,ServiceAddressIPv6:TRNLAddress;
    ServiceID:TRNLDiscoveryServiceID;
    Meta:TRNLDiscoveryMeta;
    Step:TRNLRawByteString;
    Index:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the metadata of a running discovery server can be changed');
 Watchdog:=TRNLTestWatchdog.Create('discovery metadata',60000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try

    // The service id is a fixed field of characters and carries no length of its own, so the name goes
    // in at the front and everything behind it stays zero - which is what the counter side compares
    // against. Asserted rather than clamped, because a name which does not fit is a mistake here and
    // not a case to handle at run time
    Assert(length(LOBBY_SERVICE_ID)<=SizeOf(ServiceID));
    FillChar(ServiceID,SizeOf(ServiceID),#0);
    Move(LOBBY_SERVICE_ID[1],ServiceID[0],length(LOBBY_SERVICE_ID));

    Network.AddressSetHost(ServiceAddressIPv4,'127.0.0.1');
    ServiceAddressIPv4.Port:=SERVER_PORT;
    ServiceAddressIPv6:=RNL_ADDRESS_NONE;

    // IPv4 only: the virtual network maps every RNL_HOST_ANY bind to 127.0.0.1, so a second socket
    // would want the very same address and could not come up beside the first one
    Server:=TRNLDiscoveryServer.Create(Instance,
                                       Network,
                                       SERVER_PORT,
                                       ServiceID,
                                       1,
                                       ServiceAddressIPv4,
                                       ServiceAddressIPv6,
                                       [RNL_DISCOVERY_SERVER_FLAG_IPV4],
                                       nil,
                                       ERSTE_MELDUNG);
    try

     if not Check(AskDiscoveryServer(Network,Instance,SERVER_PORT,ServiceID,FIRST_CLIENT_PORT,Meta,Step),
                  TRNLRawByteString('the discovery server has to answer a browse request at all, '+
                                    'failing step: ')+Step) then begin
      exit;
     end;

     Info('first answer: "'+TRNLRawByteString(Meta)+'"');

     CheckEqualsRawByteString(TRNLRawByteString(Meta),ERSTE_MELDUNG,
                              'and it carries what the constructor was given');

     // The point of the whole exercise: a lobby fills up, and the browse list has to show it without
     // the discovery thread being torn down and set up again
     Server.Meta:=ZWEITE_MELDUNG;

     CheckEqualsRawByteString(TRNLRawByteString(Server.Meta),ZWEITE_MELDUNG,
                              'reading it back gives what was just written');

     if not Check(AskDiscoveryServer(Network,Instance,SERVER_PORT,ServiceID,SECOND_CLIENT_PORT,Meta,Step),
                  'and the server still answers afterwards') then begin
      exit;
     end;

     Info('second answer: "'+TRNLRawByteString(Meta)+'"');

     // Read fresh per answer, so the very next request already carries it - no restart, no delay of
     // one interval, and nothing cached from when the thread was started
     CheckEqualsRawByteString(TRNLRawByteString(Meta),ZWEITE_MELDUNG,
                              'and the next browse answer carries the new value');

     // An empty one has to work as well, since a lobby which is no longer taking anybody may want to
     // say nothing rather than something stale
     Server.Meta:='';

     if not Check(AskDiscoveryServer(Network,Instance,SERVER_PORT,ServiceID,THIRD_CLIENT_PORT,Meta,Step),
                  'and it answers with an empty metadata as well') then begin
      exit;
     end;

     CheckEqualsInt64(length(Meta),0,
                      'which then arrives as empty rather than as the previous value');

    finally
     FreeAndNil(Server);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestHostBandwidthIsDividedAmongItsPeers;
const OUTGOING_BANDWIDTH_LIMIT_BITS=240000;      // 30000 bytes per second for the whole host
      COUNT_CLIENTS=3;
      HEAVY_CLIENT=2;                            // the one which is given three times the claim
      HEAVY_WEIGHT=3;
      MESSAGE_SIZE=800;
      COUNT_MESSAGES=200;
      PUMP_MILLISECONDS=4000;
      REFILL_EVERY=20;
      SERVER_PORT=18310;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Server:TRNLHost;
    Clients:array[1..COUNT_CLIENTS] of TRNLHost;
    ClientPeers:array[1..COUNT_CLIENTS] of TRNLPeer;
    ServerPeers:array[1..COUNT_CLIENTS] of TRNLPeer;
    ServerPeer:TRNLPeer;
    ServerAddress:TRNLAddress;
    Index,Round_:TRNLSizeInt;
    Event:TRNLHostEvent;
    Deadline:TRNLTime;
    Shares:array[1..COUNT_CLIENTS] of TRNLUInt32;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the outgoing bandwidth of a host is divided among its peers by weight');
 Watchdog:=TRNLTestWatchdog.Create('bandwidth division',120000);
 try

  // Local arrays are not zeroed, so anything the teardown below walks has to be nil before the first
  // line which could raise. Without this, an exception during the setup is replaced by an access
  // violation in the teardown, and the actual cause never becomes visible
  for Index:=1 to COUNT_CLIENTS do begin
   Clients[Index]:=nil;
   ClientPeers[Index]:=nil;
   ServerPeers[Index]:=nil;
   Shares[Index]:=0;
  end;

  // For the same reason, and this one bit: a host event is a record with a peer and a message
  // reference in it, and Free releases both. Handing an uninitialised one to Service and then freeing
  // it works on a stack which happens to be zeroed and dereferences whatever was there otherwise -
  // green on Linux, an access violation under wine
  Event.Initialize;
  try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try

    // One server with three peers on it. The division happens on the side which has several peers, so
    // the interesting host here is the server and the clients are only there to be its peers
    Server:=TRNLHost.Create(Instance,Network);
    try
     Server.MaximumCountChannels:=1;
     Server.ChannelTypes[0]:=RNL_PEER_RELIABLE_ORDERED_CHANNEL;
     Server.Address.Host:=RNL_HOST_ANY;
     Server.Address.Port:=SERVER_PORT;
     Server.OutgoingBandwidthLimit:=OUTGOING_BANDWIDTH_LIMIT_BITS;
     Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     Network.AddressSetHost(ServerAddress,'127.0.0.1');
     ServerAddress.Port:=SERVER_PORT;

     for Index:=1 to COUNT_CLIENTS do begin
      Clients[Index]:=TRNLHost.Create(Instance,Network);
      Clients[Index].MaximumCountChannels:=1;
      Clients[Index].ChannelTypes[0]:=RNL_PEER_RELIABLE_ORDERED_CHANNEL;
      Clients[Index].Address.Host:=RNL_HOST_ANY;
      Clients[Index].Address.Port:=SERVER_PORT+TRNLUInt16(Index);
      Clients[Index].Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
      ClientPeers[Index]:=Clients[Index].Connect(ServerAddress,1,0);
     end;

     try

      // Serviced until all three are through their handshake
      Deadline:=Instance.Time+5000;
      while Instance.Time<Deadline do begin
       Server.Service(Event,0);
       Event.Free;
       for Index:=1 to COUNT_CLIENTS do begin
        Clients[Index].Service(Event,0);
        Event.Free;
       end;
       if Server.CountPeers=COUNT_CLIENTS then begin
        break;
       end;
      end;

      if not Check(Server.CountPeers=COUNT_CLIENTS,
                   'all three clients have to be connected to the server') then begin
       exit;
      end;

      // The weight is set on the peers of the SERVER, since they are the ones sharing its uplink.
      // Collected by walking rather than by index: TRNLHost.Peers is a ring in the ordinary build and
      // an indexed list only under RNL_LINEAR_PEER_LIST, and a for-in loop is the one form which reads
      // both
      Index:=0;
      for ServerPeer in Server.Peers do begin
       inc(Index);
       ServerPeers[Index]:=ServerPeer;
       if Index=HEAVY_CLIENT then begin
        ServerPeer.BandwidthWeight:=HEAVY_WEIGHT;
       end;
      end;

      // Something for the server to send to every one of them
      for Round_:=1 to COUNT_MESSAGES div REFILL_EVERY do begin
       for Index:=1 to REFILL_EVERY do begin
        Server.BroadcastMessageRawByteString(0,TestMessageText(Index,MESSAGE_SIZE));
       end;
       Deadline:=Instance.Time+(PUMP_MILLISECONDS div (COUNT_MESSAGES div REFILL_EVERY));
       while Instance.Time<Deadline do begin
        Server.Service(Event,0);
        Event.Free;
        for Index:=1 to COUNT_CLIENTS do begin
         Clients[Index].Service(Event,0);
         Event.Free;
        end;
       end;
      end;

      for Index:=1 to COUNT_CLIENTS do begin
       Shares[Index]:=ServerPeers[Index].OutgoingBandwidthShare;
      end;

      Info('host limit '+TRNLRawByteString(IntToStr(OUTGOING_BANDWIDTH_LIMIT_BITS div 8))+
           ' bytes per second over '+TRNLRawByteString(IntToStr(Server.CountPeers))+
           ' peers, one of them at weight '+TRNLRawByteString(IntToStr(HEAVY_WEIGHT))+': shares '+
           TRNLRawByteString(IntToStr(Shares[1] div 8))+', '+
           TRNLRawByteString(IntToStr(Shares[2] div 8))+', '+
           TRNLRawByteString(IntToStr(Shares[3] div 8))+' bytes per second');

      // Weights 1, 3 and 1 out of 5, so the heavy one gets three fifths and the others one fifth each
      CheckEqualsInt64(Shares[1],OUTGOING_BANDWIDTH_LIMIT_BITS div 5,
                       'a peer of weight one gets a fifth of the host limit');

      CheckEqualsInt64(Shares[HEAVY_CLIENT],(OUTGOING_BANDWIDTH_LIMIT_BITS*3) div 5,
                       'and the peer of weight three gets three fifths of it');

      CheckEqualsInt64(Shares[3],OUTGOING_BANDWIDTH_LIMIT_BITS div 5,
                       'and the third one gets a fifth again');

      // The point of the division: the parts add up to the whole rather than each peer being allowed
      // the whole limit for itself
      CheckAtMostInt64(TRNLInt64(Shares[1])+TRNLInt64(Shares[2])+TRNLInt64(Shares[3]),
                       OUTGOING_BANDWIDTH_LIMIT_BITS,
                       'and the shares together must not exceed what the host has');

     finally
      for Index:=1 to COUNT_CLIENTS do begin
       if assigned(ClientPeers[Index]) then begin
        ClientPeers[Index].DecRef;
       end;
      end;
     end;

    finally
     for Index:=1 to COUNT_CLIENTS do begin
      FreeAndNil(Clients[Index]);
     end;
     FreeAndNil(Server);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

  finally
   Event.Finalize;
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

// One run of the controller against one shape of bottleneck. Returns false only on a host service
// error; everything else is reported through the out parameters, so that the caller can judge all four
// combinations against one set of expectations
function CongestionControlRun(const aInstance:TRNLInstance;
                              const aDrainRateBytesPerSecond:TRNLUInt32;
                              const aQueueDepthMilliseconds:TRNLUInt32;
                              const aCrossTrafficBytesPerSecond:TRNLUInt32;
                              const aServerPort,aClientPort:TRNLUInt16;
                              out aSettledRateBitsPerSecond:TRNLUInt32;
                              out aQueueingDelayMilliseconds:TRNLUInt32;
                              out aDroppedByBottleneck:TRNLUInt64;
                              // What the link actually carried, which is a second reading of the
                              // same thing and does not depend on what the application saw
                              out aDeliveredByBottleneck:TRNLUInt64;
                              // The set point over the whole run rather than at the end of it. The
                              // end alone cannot tell a controller which sat on its floor from one
                              // which passed through on its way somewhere.
                              out aLowestRateBitsPerSecond:TRNLUInt32;
                              out aMeanRateBitsPerSecond:TRNLUInt32;
                              // The two halves of the loss ratio the controller regulates on
                              out aFlightResolvedPackets:TRNLUInt32;
                              out aFlightLostPackets:TRNLUInt32;
                              // What the queueing delay is measured against, which is what a
                              // threshold relative to the path would have to be built on
                              out aBaselineRoundTripTime:TRNLUInt32;
                              // What the path lets a queue grow to, as the peer estimates it
                              out aQueueDepthEstimate:TRNLUInt32;
                              // What the controller believes the path delivers, which is what
                              // bounds its growth
                              out aDeliveryRateEstimate:TRNLUInt32;
                              // The whole trajectory, not a summary of it
                              out aTrace:TRNLRawByteString;
                              out aControllerRuns:TRNLUInt32;
                              out aPeersGivenUpOn:TRNLUInt64;
                              out aArrivedMessages:TRNLSizeInt;
                              out aElapsedMilliseconds:TRNLInt64;
                              out aMessageSize:TRNLSizeInt;
                              out aBandwidthLimitsEvents:TRNLSizeInt):boolean;
const MESSAGE_SIZE=800;
      COUNT_MESSAGES=400;
      PUMP_MILLISECONDS=6000;
      REFILL_EVERY=40;
var Network:TRNLVirtualNetwork;
    Bottleneck:TRNLTestNetworkBottleneck;
    HostPair:TRNLTestHostPair;
    ServerAddress:TRNLAddress;
    LinkIndex,Index,CountSamples:TRNLSizeInt;
    StartTime:TRNLTime;
    Sampled:TRNLUInt32;
    SumOfRates:TRNLUInt64;
begin

 result:=false;
 aSettledRateBitsPerSecond:=0;
 aQueueingDelayMilliseconds:=0;
 aDroppedByBottleneck:=0;
 aDeliveredByBottleneck:=0;
 aLowestRateBitsPerSecond:=0;
 aMeanRateBitsPerSecond:=0;
 aFlightResolvedPackets:=0;
 aFlightLostPackets:=0;
 aBaselineRoundTripTime:=0;
 aQueueDepthEstimate:=0;
 aDeliveryRateEstimate:=0;
 aTrace:='';
 aControllerRuns:=0;
 aPeersGivenUpOn:=0;
 aArrivedMessages:=0;
 aElapsedMilliseconds:=0;
 aMessageSize:=MESSAGE_SIZE;
 aBandwidthLimitsEvents:=0;
 CountSamples:=0;
 SumOfRates:=0;

 Network:=TRNLVirtualNetwork.Create(aInstance);
 try
  Bottleneck:=TRNLTestNetworkBottleneck.Create(aInstance,Network);
  try
   HostPair:=TRNLTestHostPair.Create(aInstance,Bottleneck,aServerPort,aClientPort);
   try

    // Switched on before the handshake, so that the controller sees the connection from its very
    // first round trip rather than being dropped into a running one
    HostPair.Client.CongestionControl:=true;

    if not HostPair.Connect then begin
     exit;
    end;

    Bottleneck.AddressSetHost(ServerAddress,'127.0.0.1');
    ServerAddress.Port:=aServerPort;
    LinkIndex:=Bottleneck.AddLink(ServerAddress,aDrainRateBytesPerSecond,0,aQueueDepthMilliseconds);
    if LinkIndex<0 then begin
     exit;
    end;
    if aCrossTrafficBytesPerSecond>0 then begin
     Bottleneck.SetCrossTraffic(LinkIndex,aCrossTrafficBytesPerSecond);
    end;

    StartTime:=aInstance.Time;

    // Kept fed rather than handed over in one go: a controller is only observable while there is
    // something to send, and a single burst would be drained long before it has settled.
    //
    // Reliable but UNORDERED, and that is the whole difference between a measurement and a
    // coin toss. On an ordered channel one missing sequence number withholds every message behind
    // it, so what the application has received is not what got through - it is whatever was
    // released by the last retransmission to arrive. Landing that release before or after the
    // fixed six second mark decided this test, which is why a controller sitting on its floor
    // showed up green seven times out of eight. Ordering is not what a congestion test is about.
    for Index:=1 to COUNT_MESSAGES do begin
     HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_UNORDERED].SendMessageRawByteString(TestMessageText(Index,MESSAGE_SIZE));
     if (Index mod REFILL_EVERY)=0 then begin
      if not HostPair.Pump(PUMP_MILLISECONDS div (COUNT_MESSAGES div REFILL_EVERY)) then begin
       exit;
      end;
      Sampled:=HostPair.ClientPeer.CongestionControlRate;
      if Length(aTrace)>0 then begin
       aTrace:=aTrace+' ';
      end;
      aTrace:=aTrace+TRNLRawByteString(IntToStr(Sampled div 8));
      if (CountSamples=0) or (Sampled<aLowestRateBitsPerSecond) then begin
       aLowestRateBitsPerSecond:=Sampled;
      end;
      inc(SumOfRates,Sampled);
      inc(CountSamples);
     end;
    end;

    aSettledRateBitsPerSecond:=HostPair.ClientPeer.CongestionControlRate;
    aQueueingDelayMilliseconds:=HostPair.ClientPeer.QueueingDelay;
    aDroppedByBottleneck:=Bottleneck.LinkDroppedDatagrams(LinkIndex);
    aPeersGivenUpOn:=HostPair.Client.TotalPeersGivenUpOn;
    aArrivedMessages:=HostPair.ServerReceivedMessages.Count;
    aDeliveredByBottleneck:=Bottleneck.LinkDeliveredDatagrams(LinkIndex);
    aBandwidthLimitsEvents:=HostPair.CountClientBandwidthLimitsEvents;
    if CountSamples>0 then begin
     aMeanRateBitsPerSecond:=TRNLUInt32(SumOfRates div TRNLUInt64(CountSamples));
    end;
    aBaselineRoundTripTime:=HostPair.ClientPeer.MinimumRoundTripTime;
    aQueueDepthEstimate:=HostPair.ClientPeer.QueueDepth;
    aDeliveryRateEstimate:=HostPair.ClientPeer.MaximumDeliveryRate;
    aControllerRuns:=HostPair.ClientPeer.CountCongestionControlRuns;
    aFlightResolvedPackets:=HostPair.ClientPeer.CountLastFlightResolvedPackets;
    aFlightLostPackets:=HostPair.ClientPeer.CountLastFlightLostPackets;
    aElapsedMilliseconds:=TRNLTime.RelativeDifference(aInstance.Time,StartTime);
    if aElapsedMilliseconds<1 then begin
     aElapsedMilliseconds:=1;
    end;

    result:=true;

   finally
    FreeAndNil(HostPair);
   end;
  finally
   FreeAndNil(Bottleneck);
  end;
 finally
  FreeAndNil(Network);
 end;

end;

procedure TestCongestionControlFindsTheCapacityOfFourBottlenecks;
      // Well above the floor of the controller, on purpose. At 20000 bytes per second the floor of
      // 64000 bits per second is 8000 bytes per second, so a controller which collapses all the way
      // down still looks like it is within reach of the capacity, and the collapse goes unnoticed -
      // which is exactly what happened on the first attempt
const DRAIN_RATE_BYTES_PER_SECOND=60000;
      DEEP_QUEUE_MILLISECONDS=1500;
      SHALLOW_QUEUE_MILLISECONDS=100;
      CROSS_TRAFFIC_BYTES_PER_SECOND=30000;
type TCase=record
      Name:TRNLRawByteString;
      QueueDepthMilliseconds:TRNLUInt32;
      CrossTrafficBytesPerSecond:TRNLUInt32;
      ServerPort,ClientPort:TRNLUInt16;
     end;
const CASES:array[0..3] of TCase=
       ((Name:'deep buffer';               QueueDepthMilliseconds:DEEP_QUEUE_MILLISECONDS;    CrossTrafficBytesPerSecond:0;                              ServerPort:18296; ClientPort:18297),
        (Name:'shallow buffer';            QueueDepthMilliseconds:SHALLOW_QUEUE_MILLISECONDS; CrossTrafficBytesPerSecond:0;                              ServerPort:18298; ClientPort:18299),
        (Name:'deep buffer, competitor';   QueueDepthMilliseconds:DEEP_QUEUE_MILLISECONDS;    CrossTrafficBytesPerSecond:CROSS_TRAFFIC_BYTES_PER_SECOND; ServerPort:18300; ClientPort:18301),
        (Name:'shallow buffer, competitor';QueueDepthMilliseconds:SHALLOW_QUEUE_MILLISECONDS; CrossTrafficBytesPerSecond:CROSS_TRAFFIC_BYTES_PER_SECOND; ServerPort:18302; ClientPort:18303));
var Instance:TRNLInstance;
    Index:TRNLSizeInt;
    SettledRate,QueueingDelay:TRNLUInt32;
    Dropped,GivenUpOn:TRNLUInt64;
    Arrived,MessageSize,BandwidthLimitsEvents:TRNLSizeInt;
    Delivered:TRNLUInt64;
    LowestRate,MeanRate,FlightResolved,FlightLost,Baseline,DepthEstimate:TRNLUInt32;
    DeliveryEstimate:TRNLUInt32;
    Trace:TRNLRawByteString;
    ControllerRuns:TRNLUInt32;
    Elapsed:TRNLInt64;
    AvailableBytesPerSecond,ThroughputBytesPerSecond:TRNLInt64;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the congestion controller finds the capacity of four kinds of bottleneck');
 Watchdog:=TRNLTestWatchdog.Create('congestion control',300000);
 try

  for Index:=0 to length(CASES)-1 do begin

   Instance:=TRNLInstance.Create;
   try

    if not Check(CongestionControlRun(Instance,
                                      DRAIN_RATE_BYTES_PER_SECOND,
                                      CASES[Index].QueueDepthMilliseconds,
                                      CASES[Index].CrossTrafficBytesPerSecond,
                                      CASES[Index].ServerPort,
                                      CASES[Index].ClientPort,
                                      SettledRate,
                                      QueueingDelay,
                                      Dropped,
                                      Delivered,
                                      LowestRate,
                                      MeanRate,
                                      FlightResolved,
                                      FlightLost,
                                      Baseline,
                                      DepthEstimate,
                                      DeliveryEstimate,
                                      Trace,
                                      ControllerRuns,
                                      GivenUpOn,
                                      Arrived,
                                      Elapsed,
                                      MessageSize,
                                      BandwidthLimitsEvents),
                 TRNLRawByteString('no host service error for the ')+CASES[Index].Name) then begin
     exit;
    end;

    AvailableBytesPerSecond:=TRNLInt64(DRAIN_RATE_BYTES_PER_SECOND)-TRNLInt64(CASES[Index].CrossTrafficBytesPerSecond);

    // What actually got through, averaged over the whole run. This and not the rate the controller
    // happens to hold at the end is the honest measure: a controller which halves its rate and climbs
    // back reads differently depending on where in that cycle the snapshot is taken, and in one run
    // the reading fell while the delivered data doubled
    ThroughputBytesPerSecond:=(TRNLInt64(Arrived)*TRNLInt64(MessageSize)*1000) div Elapsed;

    Info(CASES[Index].Name+': throughput '+TRNLRawByteString(IntToStr(ThroughputBytesPerSecond))+
         ' bytes per second, settled at '+TRNLRawByteString(IntToStr(SettledRate div 8))+
         ' of '+TRNLRawByteString(IntToStr(AvailableBytesPerSecond))+
         ' bytes per second available, lowest '+
         TRNLRawByteString(IntToStr(LowestRate div 8))+' and mean '+
         TRNLRawByteString(IntToStr(MeanRate div 8))+
         ' over the run, queueing delay '+TRNLRawByteString(IntToStr(QueueingDelay))+
         ' ms over a baseline of '+TRNLRawByteString(IntToStr(Baseline))+
         ' ms in a queue '+TRNLRawByteString(IntToStr(CASES[Index].QueueDepthMilliseconds))+
         ' ms deep and estimated at '+TRNLRawByteString(IntToStr(DepthEstimate))+
         ' ms, delivery believed '+TRNLRawByteString(IntToStr(DeliveryEstimate))+
         ', dropped '+TRNLRawByteString(IntToStr(Dropped))+
         ', the link carried '+TRNLRawByteString(IntToStr(Delivered))+
         ', arrived '+TRNLRawByteString(IntToStr(Arrived))+
         ', last flight '+TRNLRawByteString(IntToStr(FlightLost))+
         ' lost of '+TRNLRawByteString(IntToStr(FlightResolved))+
         ' settled, given up on '+
         TRNLRawByteString(IntToStr(GivenUpOn))+', trajectory '+Trace+
         ', controller ran '+TRNLRawByteString(IntToStr(ControllerRuns))+
         ' times, rate reported '+
         TRNLRawByteString(IntToStr(BandwidthLimitsEvents))+' times');

    // The one thing which must hold in every shape of bottleneck: the connection survives. A
    // controller which loses connections is worse than no controller
    CheckEqualsInt64(GivenUpOn,0,
                     TRNLRawByteString('no peer may be given up on for the ')+CASES[Index].Name);

    // It has to keep moving data. A controller which throttles down to its floor and stays there
    // would satisfy every latency expectation and be useless
    CheckAtLeastInt64(Arrived,1,
                      TRNLRawByteString('and data has to keep flowing for the ')+CASES[Index].Name);

    // Not far above what is actually available, which is the whole point of listening to the
    // delivery rate. The generous factor of two is deliberate: this is a corridor, not a set point,
    // and the controller is allowed to probe upwards
    CheckAtMostInt64(TRNLInt64(SettledRate div 8),AvailableBytesPerSecond*2,
                     TRNLRawByteString('and the rate must stay in the region of the capacity for the ')+CASES[Index].Name);

    // And not collapsed either, measured on what arrived rather than on the set point. Against the
    // capacity and not against the floor of the controller: sitting on the floor is a failure, and a
    // check against the floor would call it a success. A third of the capacity is not a proud number,
    // and the deep buffer with a competitor is why - see the plan; it is set where it separates a
    // working controller from one pinned at its floor, which is what this check is for
    CheckAtLeastInt64(ThroughputBytesPerSecond,AvailableBytesPerSecond div 3,
                      TRNLRawByteString('and must not have collapsed for the ')+CASES[Index].Name);

    // A ratio is only a ratio while its two halves count the same thing. The denominator is the
    // first send attempt of each packet; a numerator which counted every expired timeout of the
    // same packet would run past a hundred per cent and feed the controller a signal which cannot
    // mean what it says.
    CheckAtMostInt64(FlightLost,FlightResolved,
                     TRNLRawByteString('no more packets lost than settled in a flight for the ')+CASES[Index].Name);

    // The estimate the threshold is derived from has to be an estimate of something. Only where a
    // competitor is holding the link, because those are the two cases which actually fill the
    // buffer - without one this side never puts enough in to find out how much fits, and the
    // estimate then honestly reads lower than the link would hold.
    if CASES[Index].CrossTrafficBytesPerSecond>0 then begin
     CheckAtLeastInt64(DepthEstimate,CASES[Index].QueueDepthMilliseconds div 2,
                       TRNLRawByteString('the queue depth has to be estimated in the region of what ')+
                       TRNLRawByteString('the link holds for the ')+CASES[Index].Name);
    end;

    // And never above it. A ring of maxima which did not expire its entries would keep reporting
    // the deepest queue this connection ever saw, which on a path that has changed is a number
    // about the past.
    CheckAtMostInt64(DepthEstimate,TRNLInt64(CASES[Index].QueueDepthMilliseconds)+50,
                     TRNLRawByteString('and not above what the link holds for the ')+CASES[Index].Name);

    // The reason a game library regulates at all. A queue this long is the bufferbloat the delay
    // signal exists to prevent, and a controller which tolerates it has understood nothing
    CheckAtMostInt64(QueueingDelay,400,
                     TRNLRawByteString('and the standing queue has to stay short for the ')+CASES[Index].Name);

    // Stufe 5: the application is told, at least once, that its rate is not what it configured
    CheckAtLeastInt64(BandwidthLimitsEvents,1,
                      TRNLRawByteString('and the application has to be told the rate for the ')+CASES[Index].Name);

    // And not told on every adjustment. The controller runs once per round trip, so over six seconds
    // on a path of a few dozen milliseconds that would be hundreds of events; the threshold exists so
    // that an application does not have to filter them itself
    CheckAtMostInt64(BandwidthLimitsEvents,40,
                     TRNLRawByteString('and not told over and over for the ')+CASES[Index].Name);

   finally
    FreeAndNil(Instance);
   end;

  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestPacingSpreadsTheRateAndDropsStaleUnreliableData;
const DRAIN_RATE_BYTES_PER_SECOND=20000;
      // The same rate as the link, expressed in bits. Pacing has to make this fit; a fixed window
      // would spend the whole second in one burst at the start of it and overrun the link every time
      SENDER_LIMIT_BITS_PER_SECOND=20000*8;
      // Shallow on purpose. A burst which is spread evenly fits through it, the same burst let out at
      // once does not, so the depth is what turns the difference between the two into a measurement
      QUEUE_DEPTH_MILLISECONDS=120;
      MESSAGE_SIZE=800;
      COUNT_MESSAGES=60;
      PUMP_MILLISECONDS=3000;
      STALE_AGE_MILLISECONDS=100;
      COUNT_UNRELIABLE_MESSAGES=40;
      SERVER_PORT=18294;
      CLIENT_PORT=18295;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Bottleneck:TRNLTestNetworkBottleneck;
    HostPair:TRNLTestHostPair;
    ServerAddress:TRNLAddress;
    LinkIndex,Index:TRNLSizeInt;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('pacing spreads the rate out and stale unreliable data is dropped');
 Watchdog:=TRNLTestWatchdog.Create('pacing',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    Bottleneck:=TRNLTestNetworkBottleneck.Create(Instance,Network);
    try
     HostPair:=TRNLTestHostPair.Create(Instance,Bottleneck,SERVER_PORT,CLIENT_PORT);
     try

      if not Check(HostPair.Connect,'the host pair has to connect') then begin
       exit;
      end;

      Bottleneck.AddressSetHost(ServerAddress,'127.0.0.1');
      ServerAddress.Port:=SERVER_PORT;
      LinkIndex:=Bottleneck.AddLink(ServerAddress,DRAIN_RATE_BYTES_PER_SECOND,0,QUEUE_DEPTH_MILLISECONDS);

      if not Check(LinkIndex>=0,'and the uplink towards the server has to become the bottleneck') then begin
       exit;
      end;

      HostPair.Client.OutgoingBandwidthLimit:=SENDER_LIMIT_BITS_PER_SECOND;

      for Index:=1 to COUNT_MESSAGES do begin
       HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,MESSAGE_SIZE));
      end;

      if not Check(HostPair.Pump(PUMP_MILLISECONDS),
                   'no host service error while the paced burst goes out') then begin
       exit;
      end;

      Info('sender limited to the link rate, queue only '+
           TRNLRawByteString(IntToStr(QUEUE_DEPTH_MILLISECONDS))+' ms deep: simulator queued '+
           TRNLRawByteString(IntToStr(Bottleneck.LinkQueuedDatagrams(LinkIndex)))+', dropped '+
           TRNLRawByteString(IntToStr(Bottleneck.LinkDroppedDatagrams(LinkIndex)))+
           ', peak queueing delay '+
           TRNLRawByteString(IntToStr(Bottleneck.LinkPeakQueueDelayMilliseconds(LinkIndex)))+' ms');
      Info('messages arrived: '+TRNLRawByteString(IntToStr(HostPair.ServerReceivedMessages.Count))+
           ' of '+TRNLRawByteString(IntToStr(COUNT_MESSAGES))+', dispatches postponed: '+
           TRNLRawByteString(IntToStr(HostPair.Client.TotalOutgoingBandwidthDeferredDispatches)));

      // The point of pacing. A sender allowed exactly the rate of the link overruns a shallow queue
      // whenever it is allowed to spend its budget in one go, and does not overrun it at all when the
      // same budget is spread out evenly. Fifteen datagrams fit into 120 ms at this rate, so a full
      // second of budget released at once would be dropped by the dozen
      CheckAtMostInt64(Bottleneck.LinkDroppedDatagrams(LinkIndex),3,
                       'a sender paced to the rate of the link must not overrun a shallow queue');

      CheckAtLeastInt64(Bottleneck.LinkQueuedDatagrams(LinkIndex),20,
                        'while still having sent enough to make that statement mean something');

      CheckAtMostInt64(Bottleneck.LinkPeakQueueDelayMilliseconds(LinkIndex),QUEUE_DEPTH_MILLISECONDS,
                       'and the queue must never have been asked for more than it can hold');

      // ---- The age bound on unreliable data ----

      Bottleneck.ResetCounters;
      HostPair.Client.MaximumOutgoingUnreliableMessageAge:=STALE_AGE_MILLISECONDS;

      for Index:=1 to COUNT_UNRELIABLE_MESSAGES do begin
       HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_UNRELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,MESSAGE_SIZE));
      end;

      if not Check(HostPair.Pump(PUMP_MILLISECONDS),
                   'and none while the stale ones are being thrown away') then begin
       exit;
      end;

      // Block packets and not messages: a message of this size does not fit into a single block
      // packet at the negotiated MTU, so it travels as several, and each of them ages on its own
      Info('block packets of '+TRNLRawByteString(IntToStr(COUNT_UNRELIABLE_MESSAGES))+
           ' unreliable messages discarded on the way out because they grew older than '+
           TRNLRawByteString(IntToStr(STALE_AGE_MILLISECONDS))+' ms: '+
           TRNLRawByteString(IntToStr(HostPair.Client.TotalDiscardedStaleOutgoingBlockPackets)));

      // A whole second worth of unreliable data handed over at once, into a link which needs more
      // than a second to carry it, with an age bound of a tenth of a second. Most of it has to be
      // thrown away rather than delivered late
      CheckAtLeastInt64(HostPair.Client.TotalDiscardedStaleOutgoingBlockPackets,1,
                        'unreliable data which grew stale while waiting has to be discarded instead '+
                       'of sent late');

      // And the reliable channel is untouched by all of it: the age bound exists so that unreliable
      // traffic can be sacrificed in order to keep the reliable one flowing
      CheckEqualsInt64(HostPair.Client.TotalPeersGivenUpOn,0,
                       'and none of it may cost a connection');

     finally
      FreeAndNil(HostPair);
     end;
    finally
     FreeAndNil(Bottleneck);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestMeasurementsSeparateThePathFromTheQueue;
      // Low enough that even a slow host overruns it. Under wine the same test against a link of
      // 20000 bytes per second built a queue of only 41 ms, because the sender never managed to
      // exceed the link at all - and a measurement of a queue which was never built says nothing
const DRAIN_RATE_BYTES_PER_SECOND=8000;
      // A quarter above the capacity of the link. Without a controller an unlimited sender does not
      // congest a bottleneck, it collapses it - at ninety percent loss nothing downstream measures
      // anything meaningful. A mild and steady overload is the operating point where the three
      // measurements have to prove themselves, and it is also the one a controller has to recognise
      SENDER_LIMIT_BITS_PER_SECOND=80000;
      QUEUE_DEPTH_MILLISECONDS=2000;
      MESSAGE_SIZE=800;
      COUNT_MESSAGES=150;
      PUMP_MILLISECONDS=4000;
      SERVER_PORT=18292;
      CLIENT_PORT=18293;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Bottleneck:TRNLTestNetworkBottleneck;
    HostPair:TRNLTestHostPair;
    ServerAddress:TRNLAddress;
    LinkIndex,Index:TRNLSizeInt;
    MostResolvedInAFlight:TRNLUInt32;
    Pumped:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('the measurements tell the path apart from the queue in front of it');
 Watchdog:=TRNLTestWatchdog.Create('congestion measurements',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    Bottleneck:=TRNLTestNetworkBottleneck.Create(Instance,Network);
    try
     HostPair:=TRNLTestHostPair.Create(Instance,Bottleneck,SERVER_PORT,CLIENT_PORT);
     try

      if not Check(HostPair.Connect,'the host pair has to connect') then begin
       exit;
      end;

      // The link goes in after the handshake, so that the baseline of the round trip time is
      // established on an empty path first. That is exactly the situation a real connection is in:
      // it learns the path before it congests it
      Bottleneck.AddressSetHost(ServerAddress,'127.0.0.1');
      ServerAddress.Port:=SERVER_PORT;
      LinkIndex:=Bottleneck.AddLink(ServerAddress,DRAIN_RATE_BYTES_PER_SECOND,0,QUEUE_DEPTH_MILLISECONDS);

      if not Check(LinkIndex>=0,'and the uplink towards the server has to become the bottleneck') then begin
       exit;
      end;

      HostPair.Client.OutgoingBandwidthLimit:=SENDER_LIMIT_BITS_PER_SECOND;

      Info('baseline before the link: minimum round trip time '+
           TRNLRawByteString(IntToStr(HostPair.ClientPeer.MinimumRoundTripTime))+' ms, queueing delay '+
           TRNLRawByteString(IntToStr(HostPair.ClientPeer.QueueingDelay))+' ms');

      for Index:=1 to COUNT_MESSAGES do begin
       HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,MESSAGE_SIZE));
      end;

      // Pumped in slices so that the flight accounting can be watched while it happens. A window
      // which settled nothing publishes a sample of zero - that is what it means for a ratio to
      // have no sample - so reading the counter once at the end asks whether the last window
      // happened to contain anything, which is a question about timing and not about accounting.
      MostResolvedInAFlight:=0;
      Pumped:=true;
      for Index:=1 to 10 do begin
       Pumped:=Pumped and HostPair.Pump(PUMP_MILLISECONDS div 10);
       if not Pumped then begin
        break;
       end;
       if HostPair.ClientPeer.CountLastFlightResolvedPackets>MostResolvedInAFlight then begin
        MostResolvedInAFlight:=HostPair.ClientPeer.CountLastFlightResolvedPackets;
       end;
      end;
      // Asked once and not ten times: ten identical assertions are one assertion and nine bits of
      // noise in the count
      if not Check(Pumped,'no host service error while the link is being overrun') then begin
       exit;
      end;

      Info('after overrunning a link of '+TRNLRawByteString(IntToStr(DRAIN_RATE_BYTES_PER_SECOND))+
           ' bytes per second: minimum round trip time '+
           TRNLRawByteString(IntToStr(HostPair.ClientPeer.MinimumRoundTripTime))+' ms, queueing delay '+
           TRNLRawByteString(IntToStr(HostPair.ClientPeer.QueueingDelay))+' ms, delivery rate '+
           TRNLRawByteString(IntToStr(HostPair.ClientPeer.DeliveryRate))+' bytes per second');
      Info('last flight: '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.CountLastFlightResolvedPackets))+
           ' sent, '+TRNLRawByteString(IntToStr(HostPair.ClientPeer.CountLastFlightLostPackets))+
           ' lost; simulator queued '+TRNLRawByteString(IntToStr(Bottleneck.LinkQueuedDatagrams(LinkIndex)))+
           ', dropped '+TRNLRawByteString(IntToStr(Bottleneck.LinkDroppedDatagrams(LinkIndex)))+
           ', peak queueing delay '+
           TRNLRawByteString(IntToStr(Bottleneck.LinkPeakQueueDelayMilliseconds(LinkIndex)))+' ms');
      Info('stalled retransmissions on the client: '+
           TRNLRawByteString(IntToStr(HostPair.Client.TotalStalledRetransmissions)));

      // The baseline must not follow the queue up. If it did, the queueing delay below would be
      // measured against itself and would come out as roughly zero no matter how full the queue is
      CheckAtMostInt64(HostPair.ClientPeer.MinimumRoundTripTime,50,
                       'the baseline has to stay at the empty path and must not climb along with '+
                      'the queue');

      // Two separate statements, because the first one is about the test setup and only the second one
      // is about RNL. How much queue a sender manages to build depends on how fast the machine is:
      // under wine the same setup built 104 ms where Linux built 1090 ms, and a test which demands an
      // absolute number from the measurement is really demanding a fast host
      CheckAtLeastInt64(Bottleneck.LinkPeakQueueDelayMilliseconds(LinkIndex),50,
                        'the sender has to have overrun the link at all, otherwise there is no queue '+
                       'to measure');

      // And this is the part about RNL: whatever queue the simulator did build has to show up in the
      // measurement. A fifth of it, because the two are measured differently - the simulator reports
      // the peak of a single datagram, the peer reports a smoothed round trip time above its baseline
      CheckAtLeastInt64(HostPair.ClientPeer.QueueingDelay,
                        Bottleneck.LinkPeakQueueDelayMilliseconds(LinkIndex) div 5,
                        'and the queueing delay has to show the queue which was just built up');

      // The interesting corridor: the client attempted far more than this, and what comes back is
      // bounded by the link and not by the ambition of the sender. A third and not a half, because
      // this connection has no congestion controller running and its queue is full - so roughly half
      // of the link is spent on retransmissions of packets whose timeout expired while they sat in
      // that queue. That gap is not a measurement error, it is the cost of having no controller, and
      // the controller test further down closes it to seventy percent of the capacity
      CheckAtLeastInt64(HostPair.ClientPeer.DeliveryRate,DRAIN_RATE_BYTES_PER_SECOND div 3,
                        'the delivery rate has to be bounded by the capacity of the link');

      CheckAtMostInt64(HostPair.ClientPeer.DeliveryRate,(DRAIN_RATE_BYTES_PER_SECOND*3) div 2,
                       'and must not report more than the link can carry');

      CheckAtLeastInt64(MostResolvedInAFlight,1,
                        'and a flight has to have been accounted for somewhere along the way, '+
                        'otherwise the loss figure says nothing');

     finally
      FreeAndNil(HostPair);
     end;
    finally
     FreeAndNil(Bottleneck);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestTightBandwidthLimitDelaysInsteadOfCountingLoss;
const OUTGOING_BANDWIDTH_LIMIT_BITS=100000;      // 12500 bytes per second
      MESSAGE_SIZE=800;
      COUNT_MESSAGES=60;                         // about two seconds worth of that budget
      TIMEOUT_MILLISECONDS=20000;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    HostPair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    Elapsed:TRNLInt64;
    Arrived:boolean;
    Watchdog:TRNLTestWatchdog;
begin

 TestBegin('a tight bandwidth limit delays traffic instead of counting it as loss');
 Watchdog:=TRNLTestWatchdog.Create('tight bandwidth limit',120000);
 try

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    HostPair:=TRNLTestHostPair.Create(Instance,Network,18286,18287);
    try

     if not Check(HostPair.Connect,'the host pair has to connect') then begin
      exit;
     end;

     // After the handshake, so that only the payload transfer below is subject to the limit
     HostPair.Client.OutgoingBandwidthLimit:=OUTGOING_BANDWIDTH_LIMIT_BITS;

     for Index:=1 to COUNT_MESSAGES do begin
      HostPair.ClientPeer.Channels[RNL_TEST_HOST_PAIR_CHANNEL_RELIABLE_ORDERED].SendMessageRawByteString(TestMessageText(Index,MESSAGE_SIZE));
     end;

     Arrived:=HostPair.PumpUntilServerReceived(COUNT_MESSAGES,TIMEOUT_MILLISECONDS,Elapsed);

     Info('limit '+TRNLRawByteString(IntToStr(OUTGOING_BANDWIDTH_LIMIT_BITS))+' bit/s, '+
          TRNLRawByteString(IntToStr(HostPair.ServerReceivedMessages.Count))+' of '+
          TRNLRawByteString(IntToStr(COUNT_MESSAGES))+' messages arrived after '+
          TRNLRawByteString(IntToStr(Elapsed))+' ms');
     Info('dispatches postponed by the limiter: '+
          TRNLRawByteString(IntToStr(HostPair.Client.TotalOutgoingBandwidthDeferredDispatches))+
          ', retransmissions counted: '+
          TRNLRawByteString(IntToStr(HostPair.ClientPeer.CountPacketLoss))+
          ', ping resends: '+
          TRNLRawByteString(IntToStr(HostPair.ClientPeer.CountKeepAlivePingResends))+
          ', peers given up on: '+
          TRNLRawByteString(IntToStr(HostPair.Client.TotalPeersGivenUpOn)));

     if not Check(Arrived,'every message has to arrive, since a limit is a reason to send later '+
                          'and never a reason to lose reliable data') then begin
      exit;
     end;

     // The point of the test. Without it the measurement below would pass for the trivial reason
     // that the limiter never had to hold anything back at all
     CheckAtLeastInt64(HostPair.Client.TotalOutgoingBandwidthDeferredDispatches,1,
                       'the limiter has to have held something back, otherwise this test measures '+
                       'an unlimited connection');

     // The defect: the datagram used to be built first and refused afterwards. Building it stamps
     // the send time and counts a send attempt, so the refusal turned into a retransmission, into a
     // doubled retransmission timeout and into a packet loss count - for a path which was never
     // The harm the defect did, measured directly instead of through a counter. Building a datagram
     // and refusing it afterwards doubles the retransmission timeout of everything it touches, and
     // that alone stretched this very transfer from four seconds to nearly fifteen. The duration is
     // set by the bandwidth limit and not by the machine, so it does not wobble with system load
     CheckAtMostInt64(Elapsed,(TIMEOUT_MILLISECONDS*2) div 5,
                      'and the transfer must not take substantially longer than the bandwidth limit '+
                     'alone dictates');

     // The keep alive has its own timer and its own counter, which is what makes this assertion
     // usable. The aggregate packet loss counter is not: the smallest retransmission timeout of
     // 32 ms sits close enough to the acknowledgement aggregation of the counter side that a busy
     // machine produces a stray retransmission now and then, entirely without any defect
     CheckEqualsInt64(HostPair.ClientPeer.CountKeepAlivePingResends,0,
                      'and no ping may have to be repeated, since a ping which is merely being held '+
                     'up behind bulk data has not been lost by anything');

     CheckEqualsInt64(HostPair.Client.TotalPeersGivenUpOn,0,
                      'and no peer may be given up on, since a send attempt which never left the '+
                     'host must not consume one of the attempts either');

    finally
     FreeAndNil(HostPair);
    end;
   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure TestConnectionRequestBudgetSurvivesAHashCollision;
const BURST=20;
      PERIOD=1000;
      SEARCH_LIMIT=1000000;
var Table:PRNLConnectionKnownCandidateHostAddressHashTable;
    AddressA,AddressB,Candidate:TRNLHostAddress;
    Slots:array of TRNLUInt32;
    Entry:PRNLConnectionKnownCandidateHostAddress;
    Index,Slot,CountAllowedForA,CountAllowedForAAfterTakeOver:TRNLSizeInt;
    Time:TRNLTime;
    Found:boolean;
begin

 TestBegin('a connection request budget survives a hash collision');
 try

  Time:=1000000;
  Found:=false;
  FillChar(AddressA,SizeOf(TRNLHostAddress),#0);
  FillChar(AddressB,SizeOf(TRNLHostAddress),#0);

  // The table has one entry per slot, so two host addresses which land on the same slot are what
  // the takeover path is about. Searching for such a pair at run time rather than hard coding one
  // keeps the test independent of the hash function, and the search is deterministic because the
  // hash is.
  SetLength(Slots,TRNLConnectionKnownCandidateHostAddressHashTable.HashSize);
  for Index:=0 to length(Slots)-1 do begin
   Slots[Index]:=0;
  end;

  for Index:=1 to SEARCH_LIMIT do begin
   Candidate:=TRNLHostAddress.CreateFromIPV4(TRNLUInt32(Index));
   Slot:=TRNLHashUtils.Hash32(Candidate,SizeOf(TRNLHostAddress)) and
         TRNLConnectionKnownCandidateHostAddressHashTable.HashMask;
   if Slots[Slot]<>0 then begin
    AddressA:=TRNLHostAddress.CreateFromIPV4(Slots[Slot]);
    AddressB:=Candidate;
    Found:=true;
    break;
   end;
   Slots[Slot]:=TRNLUInt32(Index);
  end;

  if not Check(Found,'two host addresses which share a slot have to be findable') then begin
   exit;
  end;

  GetMem(Table,SizeOf(TRNLConnectionKnownCandidateHostAddressHashTable));
  try
   Table^.Clear;

   // Spend the whole burst of the first address. The point in time never moves, so nothing decays
   // underneath the measurement.
   CountAllowedForA:=0;
   for Index:=1 to BURST+1 do begin
    Entry:=Table^.Find(AddressA,true);
    if assigned(Entry) and not Entry^.RateLimiter.RateLimit(Time,BURST,PERIOD) then begin
     inc(CountAllowedForA);
    end;
   end;

   CheckEqualsInt64(CountAllowedForA,BURST,
                    'an address may send exactly its burst before it is limited');

   // The colliding address takes the slot over, and then the first one takes it back
   Entry:=Table^.Find(AddressB,true);
   Check(assigned(Entry),'the colliding address gets the same slot');

   Entry:=Table^.Find(AddressA,true);
   if not Check(assigned(Entry),'and the first address can claim it back') then begin
    exit;
   end;

   CountAllowedForAAfterTakeOver:=0;
   for Index:=1 to BURST do begin
    Entry:=Table^.Find(AddressA,true);
    if assigned(Entry) and not Entry^.RateLimiter.RateLimit(Time,BURST,PERIOD) then begin
     inc(CountAllowedForAAfterTakeOver);
    end;
   end;

   Info('allowed before the takeover: '+TRNLRawByteString(IntToStr(CountAllowedForA))+
        ', allowed after it: '+TRNLRawByteString(IntToStr(CountAllowedForAAfterTakeOver)));

   // If the takeover starts the budget from scratch, then two addresses which collide clear each
   // other's budget on every request and the limit never triggers at all. Two cooperating
   // addresses would be enough for that, which would make it a complete bypass of the very
   // mechanism this table exists for.
   CheckEqualsInt64(CountAllowedForAAfterTakeOver,0,
                    'and a takeover by a colliding address must not hand the budget back');

  finally
   FreeMem(Table);
  end;

 finally
  TestEnd;
 end;

end;

procedure TestConnectionAttemptHistoryStaysInsideItsRingBuffer;
const SERVER_PORT=18274;
      CLIENT_PORT=18275;
      COUNT_ATTEMPTS=60;
      DURATION_MILLISECONDS=2500;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Server,Client:TRNLHost;
    ServerAddress:TRNLAddress;
    Event:TRNLHostEvent;
    Peers:array of TRNLPeer;
    Index:TRNLSizeInt;
    StartTime:TRNLTime;
    Watchdog:TRNLTestWatchdog;
    Survived:boolean;
    FailureText:TRNLRawByteString;

 procedure PumpBoth;
 begin
  Event.Initialize;
  try
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    Event.Free;
   end;
   Event.Free;
   while Client.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    Event.Free;
   end;
  finally
   Event.Free;
  end;
 end;

begin

 TestBegin('the connection attempt history stays inside its ring buffer');
 Watchdog:=TRNLTestWatchdog.Create('connection attempt history',120000);
 try

  Peers:=nil;
  Survived:=true;
  FailureText:='';

  Instance:=TRNLInstance.Create;
  try
   Network:=TRNLVirtualNetwork.Create(Instance);
   try
    Server:=TRNLHost.Create(Instance,Network);
    try
     Server.Address.Host:=RNL_HOST_ANY;
     Server.Address.Port:=SERVER_PORT;
     Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

     Client:=TRNLHost.Create(Instance,Network);
     try
      Client.Address.Host:=RNL_HOST_ANY;
      Client.Address.Port:=CLIENT_PORT;
      Client.MaximumCountPeers:=COUNT_ATTEMPTS*2;
      Client.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);

      Network.AddressSetHost(ServerAddress,'127.0.0.1');
      ServerAddress.Port:=SERVER_PORT;

      SetLength(Peers,COUNT_ATTEMPTS);
      try

       // Many pending connection attempts from one address, each of which retransmits its
       // request every fPendingConnectionSendTimeout. That is what drives the attempt history
       // fast enough to wrap its ring buffer, and the run has to last past the one second after
       // which the read side starts to age entries out, because only then can the read position
       // end up ahead of the write position, which is the case that used to read past the end of
       // the array.
       for Index:=0 to COUNT_ATTEMPTS-1 do begin
        Peers[Index]:=Client.Connect(ServerAddress,1,0);
        if assigned(Peers[Index]) then begin
         Peers[Index].IncRef;
        end;
        PumpBoth;
        Sleep(1);
       end;

       StartTime:=Instance.Time;
       try
        repeat
         PumpBoth;
         Sleep(1);
        until TRNLTime.RelativeDifference(Instance.Time,StartTime)>=DURATION_MILLISECONDS;
       except
        on e:Exception do begin
         Survived:=false;
         FailureText:=TRNLRawByteString(e.ClassName+': '+e.Message);
        end;
       end;

       Info('connection attempts made: '+TRNLRawByteString(IntToStr(COUNT_ATTEMPTS))+
            ', attempts per second seen by the server: '+
            TRNLRawByteString(IntToStr(Server.ConnectionAttemptsPerSecond))+
            ', challenge difficulty: '+
            TRNLRawByteString(IntToStr(Server.ConnectionChallengeDifficultyLevel)));

       // With range checking compiled in, reading one element past the end of the history array
       // raises here rather than quietly mixing an absolute point in time into a sum of deltas
       if not Survived then begin
        Info('exception: '+FailureText);
       end;
       Check(Survived,'servicing must not raise while the attempt history wraps around');

       CheckAtLeastInt64(Server.ConnectionAttemptsPerSecond,1,
                         'and the measured attempt rate has to stay above zero, since the '+
                         'adaptive challenge difficulty is derived from it');

      finally
       for Index:=0 to length(Peers)-1 do begin
        if assigned(Peers[Index]) then begin
         Peers[Index].DecRef;
        end;
       end;
      end;

     finally
      FreeAndNil(Client);
     end;

    finally
     FreeAndNil(Server);
    end;

   finally
    FreeAndNil(Network);
   end;
  finally
   FreeAndNil(Instance);
  end;

 finally
  FreeAndNil(Watchdog);
  TestEnd;
 end;

end;

procedure RunRegressionTests;
begin

 // The cryptographic primitives first of all, because everything else rests on them and
 // because until now nothing ever checked them
 TestCryptographySelfTestsPass;
 TestHashesStreamInChunksAndHMACHandlesKeyLengths;
 TestHKDFStretchesAndRefusesPastTheVectors;
 TestAESCBC;
 TestAESGCMAgreesWithASecondImplementation;
 TestRSAAgreesWithASecondImplementation;
 TestP256AgreementIsSymmetricAndRefusesTheEdges;
 TestCertificateChainRejectsEveryBrokenPath;
 TestRealRSAChainEndsAtTheFirstTrustAnchor;
 TestSystemTrustStoreAnchorsARealChain;
 TestDTLSRecordLayerRejectsWhatDoesNotAddUp;
 TestDTLSHandshakeCompletesAgainstEveryHonestServer;
 TestDTLSHandshakeRefusesEveryBrokenServer;
 TestDTLS13HandshakeCompletesAgainstEveryHonestServer;
 TestDTLS13HandshakeRefusesEveryBrokenServer;
 TestDTLSServer;
 TestTLS13HandshakeCompletesAgainstEveryHonestServer;
 TestTLS13HandshakeRefusesEveryBrokenServer;
 TestSelfSignedServerCredentials;
 TestTLS13Server;
 TestHTTPClientAgainstALoopbackServer;
 TestDTLSPinnedRelayNeedsNoChainOrClock;
 TestDTLSRawPublicKeyStandsInForACertificate;

 // Pure configuration invariants first, they are instant and their failure explains a lot of
 // what the behavioral tests below would otherwise report in a much noisier way
 TestRetransmissionTimeoutConfigurationIsConsistent;
 TestHostBringsUpTheExpectedSockets;

 // The STUN client, which is where a parser meets datagrams from a stranger
 TestSTUNClientReadsItsMappedAddressAndRejectsMalformedAnswers;
 TestSTUNQueryWhileTheHostIsRunning;
 TestSTUNMessageIntegrityMatchesTheRFC5769Vector;
 TestConnectionOverATURNRelay;
 TestRelayReachedOverAStream;
 TestRelayReachedOverDTLS;
 TestRelayAddressGetsItsOwnFloodingBudget;
 TestRelayClientsGetABucketEachUnderACeiling;
 TestTURNChannelNumbersAreReleasedAndReused;
 TestTURNAllocationSaysWhyItWasRefused;

 // The NAT simulator, which every later punching test will rest on
 TestNATNetworkSimulatesTheFourNATKinds;

 // The candidate types, which are pure arithmetic plus one more parser for untrusted input
 TestCandidatePriorityOrderAndSerialisation;
 TestGatherCandidatesFindsHostAndServerReflexive;
 TestHolePunchingOpensTheWayForAnIncomingConnection;
 TestCandidateFanOutStaysBoundedForALongCandidateList;
 TestOneSocketPerInterfaceIsPairedWithEveryCandidate;
 TestNATMappingBehaviorIsDetectedForEveryNATKind;
 TestSimultaneousConnectResolvesToOneConnection;

 // The rate limiters, on their own before anything drives them over a network
 TestBandwidthRateLimiterHonorsItsPeriodLength;
 TestConnectionRequestBudgetSurvivesAHashCollision;

 // Test tooling correctness, everything which follows relies on it
 TestOutgoingBitFlippingSimulationActuallyFlipsBits;
 TestHandshakeFieldRewritingKeepsThePacketChecksumValid;

 // Handshake authenticity
 TestTranscriptBindingInteroperabilityMatrix;
 TestTranscriptBindingCoversTheCleartextHandshakeFields;
 TestTranscriptBindingDowngrade;
 TestRemoteLongTermPublicKeyIsVisibleAndPinnable;
 TestCertificateIsCheckedBeforeTheTokenIsHandedOver;

 // Socket level error classification
 TestSoftSendFailuresDoNotTerminateHost;
 TestHardSendFailureTerminatesHost;
 TestSoftReceiveFailuresDoNotTerminateHost;
 TestOversizedDatagramsDoNotTerminateHost;
 TestRealSocketReceiveErrorClassification;
 TestRealSocketReportsItsBoundAddress;
 TestAddressResolutionHonorsTheAskedFamily;

 // Retransmission behavior
 TestSingleLostReliablePacketIsRecoveredQuickly;
 TestReliableTransferUnderPacketLossIsTimely;

 // Bandwidth limits
 TestBandwidthLimitsReachCounterSide;
 TestBandwidthLimitedHostKeepsSendingAfterTheFirstPeriod;
 TestTightBandwidthLimitDelaysInsteadOfCountingLoss;

 // The bottleneck simulator itself, before anything is measured against it
 TestBottleneckSimulatorQueuesDelaysAndDrops;

 // What a congestion controller would have to work with
 TestMeasurementsSeparateThePathFromTheQueue;

 // Enforcing a rate by spreading it out instead of by throwing datagrams away
 TestPacingSpreadsTheRateAndDropsStaleUnreliableData;

 // And finally deciding the rate rather than being told it
 TestCongestionControlFindsTheCapacityOfFourBottlenecks;
 RunTransportTests;

 // Several peers on one host, sharing its uplink instead of racing for it
 TestHostBandwidthIsDividedAmongItsPeers;

 // A LAN lobby which fills up while it is being advertised
 TestDiscoveryMetadataCanBeChangedWhileRunning;

 // MTU probing
 TestMTUProbingTerminatesAndReportsAMTU;
 TestMTUProbingStaysWithinTheDeclaredLimits;
 TestShrinkingMTUDoesNotBlockTheOutgoingQueue;

 // The unreliable channels and their shared fragmentation
 TestUnreliableChannelsTransportShortAndLongMessages;

 // Message size constraints and keep alive independence
 TestOversizedReliableMessageDoesNotStallTheChannel;
 TestKeepAliveSurvivesOutstandingReliableBlockPackets;

 // Container behavior
 TestQueueGrowthIsNotQuadratic;

 // Peer capacity and connection flooding protection
 TestHostAcceptsExactlyItsConfiguredPeerCapacity;
 TestConnectionAttemptHistoryStaysInsideItsRingBuffer;
 TestRepeatedHandshakeRequestsDoNotEatTheFloodingBudget;

 // Address changes, disconnecting and exactly once delivery
 TestPeerFollowsAnAuthenticatedAddressChange;
 TestDelayedDisconnectAlwaysTerminates;
 TestUndeliverableReliablePacketGivesUpOnThePeer;
 TestReliableUnorderedChannelDeliversEachMessageOnce;
 TestCompressedTransferStaysIntact;

 // The platform specific poll and select code paths
 TestInterruptibleHostBlocksUntilItsTimeout;
 TestInterruptibleHostWakesUpOnInterrupt;
 TestSocketWaitDoesNotChurnKernelObjects;

end;

end.
