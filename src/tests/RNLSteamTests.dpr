// Exercises the dynamically loaded Steam ABI and a real UDP host with two different transports.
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
program RNLSteamTests;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$if defined(Windows) or defined(MSWINDOWS)}
 {$apptype console}
{$ifend}
{$h+}

uses {$ifdef unix}
      cthreads,
     {$endif}
     SysUtils,
     RNL;

type // The primary still uses real IPv4 sockets when the system has no IPv6 stack.
     TIPv4Network=class(TRNLRealNetwork)
      public
       constructor Create(const aInstance:TRNLInstance); override;
       destructor Destroy; override;
       function SocketCreate(const aType:TRNLSocketType;const aFamily:TRNLAddressFamily):TRNLSocket; override;
     end;

// IPv4 uses the native resolver and socket implementation.
constructor TIPv4Network.Create(const aInstance:TRNLInstance);
begin
 inherited Create(aInstance);
end;

// The base network owns all operating system resources.
destructor TIPv4Network.Destroy;
begin
 inherited Destroy;
end;

// An unsupported address family fails at socket creation, before bind or option handling.
function TIPv4Network.SocketCreate(const aType:TRNLSocketType;const aFamily:TRNLAddressFamily):TRNLSocket;
begin
 if aFamily=RNL_IPV6 then begin
  result:=RNL_SOCKET_NULL;
 end else begin
  result:=inherited SocketCreate(aType,aFamily);
 end;
end;

// A failed requirement ends this standalone test with the name of the failed operation.
procedure Require(const aCondition:boolean;const aReason:TRNLString);
begin
 if not aCondition then begin
  raise Exception.Create(aReason);
 end;
end;

// A missing runtime and an uninitialized client must leave the process available for UDP.
procedure TestUnavailable(const aInstance:TRNLInstance;const aPath:TRNLString);
var Steam:TRNLSteamNetwork;
begin
 try
  Steam:=TRNLSteamNetwork.Create(aInstance,aPath);
  Steam.Free;
  Require(false,'Unexpectedly attached to Steam');
 except
  on Error:ERNLException do begin
   Require(Error is ERNLSteamNetwork,'Wrong exception class');
  end;
 end;
end;

// Direct datagrams exercise port allocation, non-consuming waits and session admission.
procedure TestPorts(const aServer,aClient:TRNLSteamNetwork);
var ServerSocket,ClientSocket,Other:TRNLSocket;
    ServerAddress,ClientAddress,Sender:TRNLAddress;
    Conditions:TRNLSocketWaitConditions;
    Interrupt:TRNLNetworkEvent;
    Value:TRNLUInt32;
begin
 ServerSocket:=aServer.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV6);
 Other:=aServer.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV6);
 ClientSocket:=aClient.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV6);
 Interrupt:=TRNLNetworkEvent.Create;
 try
  // Two virtual sockets cannot consume each other's channel.
  ServerAddress:=TRNLSteamNetwork.AddressFor(aServer.LocalSteamID,3456);
  Require(aServer.SocketBind(ServerSocket,@ServerAddress,RNL_IPV6),'Server bind');
  Require(not aServer.SocketBind(Other,@ServerAddress,RNL_IPV6),'Duplicate bind');
  Require(aServer.SocketBind(Other,nil,RNL_IPV6),'Second bind');
  Require(aClient.SocketBind(ClientSocket,nil,RNL_IPV6),'Dynamic bind');
  Require(aClient.SocketGetAddress(ClientSocket,ClientAddress,RNL_IPV6),'Local identity');
  Require((ClientAddress.Port<>0) and (TRNLSteamNetwork.SteamIDOf(ClientAddress)=aClient.LocalSteamID),
          'SteamID and ephemeral port');

  // A lobby decision precedes a send, which would otherwise implicitly open the session.
  Value:=$10203040;
  Require(aClient.Send(ClientSocket,@ServerAddress,Value,4,RNL_IPV6)=0,'Unapproved destination');
  aClient.AllowPeer(aServer.LocalSteamID);
  aServer.AllowPeer(aClient.LocalSteamID);
  Require(aClient.Send(ClientSocket,@ServerAddress,Value,4,RNL_IPV6)=4,'First message');
  Conditions:=[RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE];
  Require(aServer.SocketWait([Other],Conditions,0) and (Conditions=[]),'Distinct channels');
  Conditions:=[RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE];
  Require(aServer.SocketWait([ServerSocket],Conditions,5) and
          (RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE in Conditions),'Input ready');

  // Revocation also invalidates a message already read by SocketWait.
  aServer.RemovePeer(aClient.LocalSteamID);
  Require(aServer.Receive(ServerSocket,@Sender,Value,4,RNL_IPV6)=0,'Pending input revoked');
  Require(aClient.Send(ClientSocket,@ServerAddress,Value,4,RNL_IPV6)=4,'Message after revocation');
  Require(aServer.Receive(ServerSocket,@Sender,Value,4,RNL_IPV6)=0,'Open session filtered');
  aServer.AllowPeer(aClient.LocalSteamID);
  Require(aClient.Send(ClientSocket,@ServerAddress,Value,4,RNL_IPV6)=4,'Readmitted peer');
  Value:=0;
  Require(aServer.Receive(ServerSocket,@Sender,Value,4,RNL_IPV6)=4,'Datagram length');
  Require(Sender.Equals(ClientAddress) and (Value=$10203040),'Return address and payload');

  // Steam waits observe the same service interrupt as ordinary sockets.
  Interrupt.SetEvent;
  Conditions:=[RNL_SOCKET_WAIT_CONDITION_SERVICE_INTERRUPT,RNL_SOCKET_WAIT_CONDITION_IO_RECEIVE];
  Require(aServer.SocketWait([ServerSocket],Conditions,100,Interrupt) and
          (RNL_SOCKET_WAIT_CONDITION_SERVICE_INTERRUPT in Conditions),'Service interrupt');
 finally
  Interrupt.Free;
  aClient.SocketDestroy(ClientSocket);
  aServer.SocketDestroy(Other);
  aServer.SocketDestroy(ServerSocket);
 end;
end;

// A virtual source with the same bytes as a Steam identity must stay outside the session.
procedure TestReservedAddress(const aInstance:TRNLInstance;const aSteam:TRNLSteamNetwork);
var Primary:TRNLVirtualNetwork;
    Composite:TRNLCompositeNetwork;
    Sender,Receiver:TRNLSocket;
    Source,Destination,ReceivedFrom:TRNLAddress;
    Value:TRNLUInt32;
begin
 Primary:=TRNLVirtualNetwork.Create(aInstance);
 Composite:=nil;
 try
  Composite:=TRNLCompositeNetwork.Create(aInstance,Primary,aSteam);
  Receiver:=Composite.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV6);
  Sender:=Primary.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV6);
  try
   // The primary supplies both the source bytes and the destination address.
   Destination:=RNL_ADDRESS_EMPTY;
   Destination.Host.Addr[15]:=1;
   Destination.Port:=3500;
   Source:=TRNLSteamNetwork.AddressFor(aSteam.LocalSteamID,3501);
   Require(Composite.SocketBind(Receiver,@Destination,RNL_IPV6),'Composite test binding');
   Require(Primary.SocketBind(Sender,@Source,RNL_IPV6),'Synthetic source binding');
   Value:=123;
   Require(Primary.Send(Sender,@Destination,Value,4,RNL_IPV6)=4,'Primary input queued');
   Require(Composite.Receive(Receiver,@ReceivedFrom,Value,4,RNL_IPV6)=0,'Primary cannot assert a SteamID');

   // A rejected virtual send cannot escape to an identically addressed primary socket.
   Require(Composite.Send(Receiver,@Source,Value,4,RNL_IPV6)=0,'Unknown virtual destination');
   Require(Primary.Receive(Sender,@ReceivedFrom,Value,4,RNL_IPV6)=0,'No IP fallback');
  finally
   Primary.SocketDestroy(Sender);
   Composite.SocketDestroy(Receiver);
  end;
 finally
  Composite.Free;
  Primary.Free;
 end;
end;

// The same host can retry its native bind after the conflicting virtual port becomes available.
procedure TestBusyPort(const aInstance:TRNLInstance;const aSteam:TRNLSteamNetwork);
var Primary:TIPv4Network;
    Composite:TRNLCompositeNetwork;
    Host:TRNLHost;
    Socket:TRNLSocket;
    Address:TRNLAddress;
    Rejected:boolean;
begin
 Primary:=TIPv4Network.Create(aInstance);
 Composite:=nil;
 Host:=nil;
 try
  Composite:=TRNLCompositeNetwork.Create(aInstance,Primary,aSteam);
  Host:=TRNLHost.Create(aInstance,Composite);
  Socket:=aSteam.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV6);
  try
   Require(aSteam.SocketBind(Socket,nil,RNL_IPV6),'Reserve virtual port');
   Require(aSteam.SocketGetAddress(Socket,Address,RNL_IPV6),'Read reserved port');
   Host.Address.Port:=Address.Port;

   // Only the Steam endpoint is occupied.
   Rejected:=false;
   try
    Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
   except
    on ERNLSteamNetwork do begin
     Rejected:=true;
    end;
   end;
   Require(Rejected and (Host.CountSockets=0),'Busy channel releases native socket');
  finally
   aSteam.SocketDestroy(Socket);
  end;
  Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
  Require(Host.CountSockets=1,'Native port reusable');
 finally
  Host.Free;
  Composite.Free;
  Primary.Free;
 end;
end;

// IPv4, IPv6 and Steam clients connect concurrently and exchange different payloads.
procedure TestMixedHost(const aInstance:TRNLInstance;const aServer,aClient:TRNLSteamNetwork;
                        const aIPv4Only:boolean);
var Native:TRNLRealNetwork;
    Probe:TRNLSocket;
    Composite:TRNLCompositeNetwork;
    Server,UDPClient,IPv6Client,SteamClient:TRNLHost;
    Address:TRNLAddress;
    Deadline:TRNLTime;
    SawSteam,SawUDP,SawIPv6:boolean;

 // Both transports run the same RNL handshake, negotiated extensions and reliable channel.
 function NewHost(const aNetwork:TRNLNetwork;const aMode:TRNLHostAddressFamilyWorkMode):TRNLHost;
 begin
  result:=TRNLHost.Create(aInstance,aNetwork);
  try
   result.MaximumCountChannels:=1;
   result.ChannelTypes[0]:=RNL_PEER_RELIABLE_ORDERED_CHANNEL;
   result.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   result.Start(aMode);
  except
   result.Free;
   raise;
  end;
 end;

 // An echo to the wrong transport or to the wrong virtual port cannot pass this check.
 procedure Service(const aHost:TRNLHost;const aPayload:TRNLRawByteString);
 var Event:TRNLHostEvent;
     Data:TRNLRawByteString;
 begin
  Event.Initialize;
  try
   case aHost.Service(Event,1) of
    RNL_HOST_SERVICE_STATUS_ERROR:begin
     Require(false,'Host service error');
    end;
    RNL_HOST_SERVICE_STATUS_EVENT:begin
     case Event.Type_ of
      RNL_HOST_EVENT_TYPE_PEER_APPROVAL:begin
       Require(Event.Peer.DatagramAcks,'Negotiated datagram acknowledgments');
       Event.Peer.Channels[0].SendMessageRawByteString(aPayload);
      end;
      RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
       Data:=Event.Message.AsRawByteString;
       if aHost=Server then begin
        Require(TRNLSteamNetwork.IsSteamAddress(Event.Peer.Address^)=(Data='steam'),'Sender classification');
        if Data='steam' then begin
         Require(TRNLSteamNetwork.SteamIDOf(Event.Peer.Address^)=aClient.LocalSteamID,'Remote SteamID');
        end;
        Event.Peer.Channels[0].SendMessage(Event.Message);
       end else begin
        Require(Data=aPayload,'Misdirected reply');
        if aHost=SteamClient then begin
         SawSteam:=true;
        end else if aHost=IPv6Client then begin
         SawIPv6:=true;
        end else begin
         SawUDP:=true;
        end;
       end;
      end;
     end;
    end;
   end;
  finally
   Event.Free;
  end;
 end;

begin
 if aIPv4Only then begin
  Native:=TIPv4Network.Create(aInstance);
 end else begin
  Native:=TRNLRealNetwork.Create(aInstance);
 end;
 Composite:=nil;
 Server:=nil;
 UDPClient:=nil;
 IPv6Client:=nil;
 SteamClient:=nil;
 try
  // Every available route shares the dynamically assigned destination port.
  Composite:=TRNLCompositeNetwork.Create(aInstance,Native,aServer);
  Server:=NewHost(Composite,RNL_HOST_ADDRESS_FAMILY_WORK_MODE_AUTOMATIC);
  UDPClient:=NewHost(Native,RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
  Probe:=Native.SocketCreate(RNL_SOCKET_TYPE_DATAGRAM,RNL_IPV6);
  if Probe<>RNL_SOCKET_NULL then begin
   Native.SocketDestroy(Probe);
   IPv6Client:=NewHost(Native,RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV6_ONLY);
  end else begin
   writeln('Testing IPv4 and Steam without native IPv6');
  end;
  SteamClient:=NewHost(aClient,RNL_HOST_ADDRESS_FAMILY_WORK_MODE_AUTOMATIC);
  Address:=RNL_ADDRESS_EMPTY;
  Address.Host:=RNL_HOST_IPV4_LOCALHOST;
  Address.Port:=Server.Address^.Port;
  Require(Address.Port<>0,'Ephemeral server port');
  UDPClient.Connect(Address,1);
  Address.Host:=RNL_HOST_ANY;
  Address.Host.Addr[15]:=1;
  if assigned(IPv6Client) then begin
   IPv6Client.Connect(Address,1);
  end;
  SteamClient.Connect(TRNLSteamNetwork.AddressFor(aServer.LocalSteamID,Address.Port),1);

  // Blocking waits on the server must wake for every input source.
  SawSteam:=false;
  SawUDP:=false;
  SawIPv6:=false;
  Deadline:=aInstance.Time+5000;
  while (aInstance.Time<Deadline) and not (SawSteam and SawUDP and (SawIPv6 or not assigned(IPv6Client))) do begin
   Service(Server,'');
   Service(UDPClient,'udp');
   if assigned(IPv6Client) then begin
    Service(IPv6Client,'ipv6');
   end;
   Service(SteamClient,'steam');
  end;
  if not (SawUDP and SawSteam and (SawIPv6 or not assigned(IPv6Client))) then begin
   writeln('Server port ',Address.Port,', sockets ',Server.CountSockets,', peers ',Server.CountPeers,
           ', received ',Server.TotalReceivedPackets,', soft failures ',Server.TotalSoftSendFailures);
   writeln('UDP received ',UDPClient.TotalReceivedPackets,', soft failures ',UDPClient.TotalSoftSendFailures,
           ', Steam received ',SteamClient.TotalReceivedPackets,', soft failures ',SteamClient.TotalSoftSendFailures);
   if assigned(IPv6Client) then begin
    writeln('IPv6 received ',IPv6Client.TotalReceivedPackets,', soft failures ',IPv6Client.TotalSoftSendFailures);
   end;
  end;
  Require(SawUDP,'UDP reply missing');
  Require(SawIPv6 or not assigned(IPv6Client),'IPv6 reply missing');
  Require(SawSteam,'Steam reply missing');
 finally
  SteamClient.Free;
  IPv6Client.Free;
  UDPClient.Free;
  Server.Free;
  Composite.Free;
  Native.Free;
 end;
end;

// The first client owns initialization. The second borrows the same dynamically loaded library.
procedure Run;
var Instance:TRNLInstance;
    Server,Client:TRNLSteamNetwork;
    LibraryName:TRNLString;
begin
 Require(ParamCount=1,'Expected the path to the test library');
 LibraryName:=ExpandFileName(ParamStr(1));
 Instance:=TRNLInstance.Create;
 Server:=nil;
 Client:=nil;
 try
  TestUnavailable(Instance,LibraryName+'.missing');
  TestUnavailable(Instance,LibraryName);
  Server:=TRNLSteamNetwork.Create(Instance,LibraryName,true);
  Client:=TRNLSteamNetwork.Create(Instance,LibraryName);
  Server.RunCallbacks;
  Client.RunCallbacks;
  Require(Server.LocalSteamID<>Client.LocalSteamID,'Distinct test identities');
  TestPorts(Server,Client);
  TestReservedAddress(Instance,Server);
  TestBusyPort(Instance,Server);
  TestMixedHost(Instance,Server,Client,false);
  TestMixedHost(Instance,Server,Client,true);
 finally
  Client.Free;
  Server.Free;
  Instance.Free;
 end;
end;

begin
 try
  Run;
  writeln('Steam and composite transport tests passed');
 except
  on Error:Exception do begin
   writeln(Error.ClassName,' ',Error.Message);
   Halt(1);
  end;
 end;
end.
