// Exercises channel scheduling and transport negotiation on an isolated virtual network.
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
unit RNLTestTransport;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}

interface

procedure RunTransportTests;

implementation

uses SysUtils,
     RNL,
     RNLSerialization,
     RNLTestFramework,
     RNLTestNetworkFaultInjector,
     RNLTestNetworkBottleneck,
     RNLTestHostPair;

// One reliable event per twenty snapshots must not set the bandwidth budget for the entire game.
procedure TestSnapshotTraffic(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork;const aMixed:boolean);
var Pair:TRNLTestHostPair;
    Index:TRNLSizeInt;
    Data:TRNLRawByteString;
begin
 TestBegin('60 Hz snapshot traffic with '+TRNLRawByteString(IntToStr(ord(aMixed)*5))+' percent reliable data');
 Pair:=TRNLTestHostPair.Create(aInstance,aNetwork);
 try
  Pair.Client.CongestionControl:=true;
  if not Check(Pair.Connect,'the snapshot link connects') then begin
   exit;
  end;

  // About 240 kbit/s of application data on a link with no bottleneck.
  Data:=TRNLRawByteString(StringOfChar('s',500));
  for Index:=1 to 120 do begin
   if aMixed and ((Index mod 20)=1) then begin
    Pair.ClientPeer.Channels[0].SendMessageRawByteString(Data);
   end else begin
    Pair.ClientPeer.Channels[2].SendMessageRawByteString(Data);
   end;
   if not Pair.Pump(16+ord((Index mod 3)<>0)) then begin
    Check(false,'the snapshot link stays up');
    exit;
   end;
  end;

  // A low reliable throughput on its own says nothing about total capacity.
  CheckAtLeastInt64(Pair.ClientPeer.CongestionControlRate,240000,'the sender can sustain the offered load');
  CheckAtLeastInt64(Pair.ServerReceivedMessages.Count,110,'nearly all snapshots arrive on time');
 finally
  Pair.Free;
  TestEnd;
 end;
end;

// Both extension policies can be deployed separately in either direction.
procedure TestNegotiation(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
var Pair:TRNLTestHostPair;
    Scenario:TRNLSizeInt;
begin
 TestBegin('transport negotiation, partial support and required modes');
 try
  for Scenario:=0 to 5 do begin
   Pair:=TRNLTestHostPair.Create(aInstance,aNetwork);
   try
    // The old endpoint uses ordered reliability in the same slot.
    Pair.Client.ChannelTypes[0]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
    Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Allowed;
    Pair.Client.ReliableSequencedMode:=TRNLProtocolExtensionMode.Allowed;
    case Scenario of
     1:begin
      Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
     end;
     2:begin
      Pair.Server.ChannelTypes[0]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
      Pair.Server.ReliableSequencedMode:=TRNLProtocolExtensionMode.Required;
     end;
     3:begin
      Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
     end;
     4:begin
      Pair.Client.ReliableSequencedMode:=TRNLProtocolExtensionMode.Off;
      Pair.Server.ReliableSequencedMode:=TRNLProtocolExtensionMode.Required;
     end;
     5:begin
      Pair.Client.ChannelTypes[0]:=RNL_PEER_RELIABLE_ORDERED_CHANNEL;
      Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Off;
      Pair.Client.ReliableSequencedMode:=TRNLProtocolExtensionMode.Off;
      Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Allowed;
      Pair.Server.ReliableSequencedMode:=TRNLProtocolExtensionMode.Allowed;
      Pair.Server.ChannelTypes[0]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
     end;
    end;

    // Required modes reject silent fallback on either side.
    if Scenario in [3,4] then begin
     Check(not Pair.Connect(250),'an unsupported required extension prevents connection');
    end else if Check(Pair.Connect(1500),'the common protocol connects') then begin
     Check((Pair.ClientPeer.DatagramAcks=(Scenario=1)) and (Pair.ServerPeer.DatagramAcks=(Scenario=1)),
           'both datagram modes agree');
     Check((Pair.ClientPeer.ReliableSequenced=(Scenario=2)) and (Pair.ServerPeer.ReliableSequenced=(Scenario=2)),
           'both channel modes agree');
     Pair.ClientPeer.Channels[0].SendMessageRawByteString('old');
     Pair.ClientPeer.Channels[0].SendMessageRawByteString('new');
     Pair.Pump(100);
     CheckEqualsInt64(Pair.ServerReceivedMessages.Count,2-ord(Scenario=2),'ordered fallback retains both states');
     Check(Pair.ServerReceivedMessages.IndexOf('new')>=0,'the final state arrives');
    end;
   finally
    Pair.Free;
   end;
  end;
 finally
  TestEnd;
 end;
end;

// A future request may advertise additional capabilities. Only the common selection is bound
// into the challenge and signed transcript, including when a known bit is mandatory.
procedure TestFutureOffers(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
var Faults:TRNLNetworkFaultInjector;
    Header:TRNLProtocolHandshakePacketHeader;
    Offset:TRNLSizeUInt;

 // Only the offer is changed. The real responder constructs every subsequent packet.
 procedure Exercise(const aPatch,aExpected:TRNLUInt16;const aRequireACK,aConnect:boolean);
 var Pair:TRNLTestHostPair;
     Patch:TRNLUInt16;
 begin
  Patch:=TRNLEndianness.HostToLittleEndian16(aPatch);
  Faults.RewriteOutgoingHandshakeField(ord(RNL_PROTOCOL_HANDSHAKE_PACKET_TYPE_CONNECTION_REQUEST),
                                       Offset,Patch,SizeOf(Patch));
  Pair:=TRNLTestHostPair.Create(aInstance,Faults);
  try
   Pair.Client.TranscriptBindingMode:=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED;
   Pair.Server.TranscriptBindingMode:=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED;
   Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Allowed;
   Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Allowed;
   Pair.Client.ReliableSequencedMode:=TRNLProtocolExtensionMode.Allowed;
   Pair.Server.ReliableSequencedMode:=TRNLProtocolExtensionMode.Allowed;
   if aRequireACK then begin
    Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   end;

   // A missing mandatory bit must reject even if all the unknown bits are set.
   if not aConnect then begin
    Check(not Pair.Connect(250),'unknown bits cannot satisfy a required feature');
   end else if Check(Pair.Connect(1500),'the selected capabilities authenticate') then begin
    Check((Pair.ClientPeer.DatagramAcks=((aExpected and 1)<>0)) and
          (Pair.ServerPeer.DatagramAcks=Pair.ClientPeer.DatagramAcks),'common datagram capability');
    Check((Pair.ClientPeer.ReliableSequenced=((aExpected and 2)<>0)) and
          (Pair.ServerPeer.ReliableSequenced=Pair.ClientPeer.ReliableSequenced),'common sequenced capability');
   end;
  finally
   Pair.Free;
  end;
 end;

begin
 TestBegin('forward compatibility of tagged extension offers');
 Faults:=TRNLNetworkFaultInjector.Create(aInstance,aNetwork);
 try
  Offset:=TRNLPtrUInt(@Header.ProtocolVersion)-TRNLPtrUInt(@Header);
  Exercise($e504,0,false,true);
  Exercise($e505,1,true,true);
  Exercise($e506,2,false,true);
  Exercise($e507,3,true,true);
  Exercise($e5ff,3,true,true);
  Exercise($e5fe,0,true,false);
  Exercise($e603,0,false,true);
  Exercise($0003,0,false,true);
 finally
  Faults.Free;
  TestEnd;
 end;
end;

// Missing unreliable data contributes to loss but is never retransmitted. A newer reliable
// generation replaces an incomplete predecessor and itself survives a lost fragment.
procedure TestTransportFeedback(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
var Faults:TRNLNetworkFaultInjector;
    Pair:TRNLTestHostPair;
    Channel:TRNLPeerChannel;
    Data:TRNLRawByteString;
    Index:TRNLSizeInt;
    Before:TRNLUInt64;
begin
 TestBegin('datagram feedback and reliable state replacement under loss');
 Faults:=TRNLNetworkFaultInjector.Create(aInstance,aNetwork);
 try
  Pair:=TRNLTestHostPair.Create(aInstance,Faults);
  try
   Pair.Client.TranscriptBindingMode:=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED;
   Pair.Server.TranscriptBindingMode:=RNL_PROTOCOL_TRANSCRIPT_BINDING_REQUIRED;
   Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Allowed;
   Pair.Client.ReliableSequencedMode:=TRNLProtocolExtensionMode.Required;
   Pair.Server.ReliableSequencedMode:=TRNLProtocolExtensionMode.Required;
   Pair.Client.ChannelTypes[0]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
   Pair.Server.ChannelTypes[0]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
   if not Check(Pair.Connect(1500),'both extensions compose with transcript signing') then begin
    exit;
   end;

   // A burst larger than the bitmap spans several overlapping reports.
   Data:=TRNLRawByteString(StringOfChar('u',600));
   Faults.DropNextOutgoingDatagrams(1,500);
   for Index:=1 to 140 do begin
    Pair.ClientPeer.Channels[2].SendMessageRawByteString(Data);
   end;
   Check(Pair.Pump(1100),'the datagram link stays up');
   CheckEqualsInt64(Pair.ServerReceivedMessages.Count,139,'no unreliable retransmission');
   CheckAtLeastInt64(Pair.ClientPeer.AcknowledgedDatagrams,139,'all successful datagrams are accounted for');
   CheckAtLeastInt64(Pair.ClientPeer.LostDatagrams,1,'the missing datagram timed out');
   CheckAtLeastInt64(Pair.ClientPeer.MaximumDeliveryRate,20000,'unreliable bytes contribute to delivery');
   Before:=Pair.ClientPeer.AcknowledgedDatagrams;
   Pair.Pump(80);
   CheckAtMostInt64(Pair.ClientPeer.AcknowledgedDatagrams-Before,3,'no acknowledgment loop');

   // One lost fragment of each state. Only the newer state may be completed.
   Pair.ServerReceivedMessages.Clear;
   Channel:=Pair.ClientPeer.Channels[0];
   Channel.MaximumOutgoingMessages:=1;
   Faults.DropNextOutgoingDatagrams(1,500);
   Channel.SendMessageRawByteString(TRNLRawByteString(StringOfChar('a',4000)));
   Pair.Pump(5);
   Faults.DropNextOutgoingDatagrams(1,500);
   Data:=TRNLRawByteString(StringOfChar('b',5000));
   Check(Channel.TrySendMessageData(@Data[1],length(Data)),'replacement reuses the occupied slot');
   Check(Pair.Pump(1000),'the state channel survives a lost fragment');
   CheckEqualsInt64(Pair.ServerReceivedMessages.Count,1,'exactly one completed state');
   Check(Pair.ServerReceivedMessages.IndexOf(string(Data))=0,'all fragments belong to the latest state');
   CheckEqualsInt64(Channel.PendingBytes,0,'all fragment charges were released');
   CheckEqualsInt64(Channel.ReplacedMessages,1,'the previous generation was retired');
  finally
   Pair.Free;
  end;
 finally
  Faults.Free;
  TestEnd;
 end;
end;

// A very late datagram can still be accepted by the replay window after leaving the ACK bitmap.
procedure TestReorderedDatagram(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
const Port=18646;
var Link:TRNLTestNetworkBottleneck;
    Pair:TRNLTestHostPair;
    Destination:TRNLAddress;
    Payload:TRNLRawByteString;
    Index,Path:TRNLSizeInt;
    Before:TRNLUInt64;
begin
 TestBegin('a late datagram beyond the 64-bit acknowledgment bitmap');
 Link:=TRNLTestNetworkBottleneck.Create(aInstance,aNetwork);
 try
  Pair:=TRNLTestHostPair.Create(aInstance,Link,Port,Port+1);
  try
   Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   if not Check(Pair.Connect,'the link connects') then begin
    exit;
   end;
   Pair.Pump(30);
   Before:=Pair.ClientPeer.AcknowledgedDatagrams;

   // Only the first datagram experiences the propagation delay.
   Link.AddressSetHost(Destination,'127.0.0.1');
   Destination.Port:=Port;
   Path:=Link.AddLink(Destination,12500000,0,0,100);
   Payload:=TRNLRawByteString(StringOfChar('x',600));
   Pair.ClientPeer.Channels[3].SendMessageRawByteString(Payload);
   Pair.Pump(3);
   Link.SetDrainRate(Path,0);
   for Index:=1 to 70 do begin
    Pair.ClientPeer.Channels[3].SendMessageRawByteString(Payload);
   end;
   Pair.Pump(30);
   CheckEqualsInt64(Pair.ServerReceivedMessages.Count,70,'the burst overtakes the delayed datagram');
   Pair.Pump(350);
   CheckEqualsInt64(Pair.ServerReceivedMessages.Count,71,'the delayed payload also arrives');
   CheckAtLeastInt64(Pair.ClientPeer.AcknowledgedDatagrams-Before,71,'all 71 datagrams received feedback');
   CheckEqualsInt64(Pair.ClientPeer.LostDatagrams,0,'reordering did not register as loss');
  finally
   Pair.Free;
  end;
 finally
  Link.Free;
  TestEnd;
 end;
end;

// Rejection must preserve queued data. Age applies even before Service packetizes a message.
procedure TestChannelLimits(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
var Pair:TRNLTestHostPair;
    Channel:TRNLPeerChannel;
    Data:TRNLRawByteString;
begin
 TestBegin('queue bounds, enqueue deadlines and unsent state replacement');
 Pair:=TRNLTestHostPair.Create(aInstance,aNetwork);
 try
  if not Check(Pair.Connect,'the test link connects') then begin
   exit;
  end;
  Channel:=Pair.ClientPeer.Channels[0];
  Channel.MaximumOutgoingMessages:=1;
  Channel.MaximumOutgoingBytes:=4096;
  Data:=TRNLRawByteString(StringOfChar('d',4097));
  Check(not Channel.TrySendMessageData(@Data[1],4097),'a byte overflow is refused');
  Check(Channel.TrySendMessageData(@Data[1],4096),'an exact fit is accepted');
  Pair.Pump(0);
  Check(not Channel.TrySendMessageData(@Data[1],1),'unacknowledged fragments retain their charge');
  Pair.Pump(100);
  CheckEqualsInt64(Channel.PendingMessages,0,'acknowledgments release the reservation');

  // Pending states can be coalesced without leaving a gap in an ordered channel.
  Channel.ReplacePendingMessages:=true;
  Channel.SendMessageRawByteString('first');
  Channel.SendMessageRawByteString('last');
  Check(not Channel.TrySendMessageData(@Data[1],4097),'a rejected replacement preserves the previous state');
  Pair.Client.MaximumOutgoingUnreliableMessageAge:=10;
  Pair.ClientPeer.Channels[2].SendMessageRawByteString('expired');
  Pair.ClientPeer.Channels[3].MaximumOutgoingUnreliableMessageAge:=0;
  Pair.ClientPeer.Channels[3].SendMessageRawByteString('retained');
  Sleep(30);
  Pair.Pump(120);
  CheckEqualsInt64(Pair.ServerReceivedMessages.Count,3,'only current messages arrive');
  Check(Pair.ServerReceivedMessages.IndexOf('last')>=0,'the newest state survives');
  Check(Pair.ServerReceivedMessages.IndexOf('retained')>=0,'the channel deadline overrides the host');
  CheckEqualsInt64(Channel.RejectedMessages,3,'all rejections are visible');
  CheckEqualsInt64(Channel.ReplacedMessages,1,'replacement is independent of rejection');

  // This backlog already resides in the peer FIFO when replacement is enabled.
  Pair.Client.OutgoingBandwidthLimit:=64000;
  Channel:=Pair.ClientPeer.Channels[3];
  Channel.SendMessageRawByteString(TRNLRawByteString(StringOfChar('x',600)));
  Channel.SendMessageRawByteString(TRNLRawByteString(StringOfChar('y',600)));
  Pair.Pump(0);
  Channel.MaximumOutgoingMessages:=1;
  Channel.ReplacePendingMessages:=true;
  Channel.SendMessageRawByteString('replacement');
  CheckEqualsInt64(Channel.PendingMessages,1,'one paced state after replacement');
  CheckEqualsInt64(Channel.PendingBytes,11,'replaced blocks release their byte budget');
  Pair.Pump(350);
  Check(Pair.ServerReceivedMessages.IndexOf('replacement')>=0,'the replacement reaches the peer');
  Check(Pair.ServerReceivedMessages.IndexOf(StringOfChar('y',600))<0,'the obsolete paced state stays off the wire');
 finally
  Pair.Free;
  TestEnd;
 end;
end;

// Later snapshots must pass an already fragmented transfer at the next pacing opportunity.
procedure TestSnapshotLatency(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
const Frames=60;
type // Insertion-sorted latency samples for the nearest-rank percentiles.
     TLatencies=array[1..Frames] of TRNLInt64;
var Pair:TRNLTestHostPair;
    Samples:TLatencies;
    Frame,Index:TRNLSizeInt;
    Start,Sent:TRNLTime;
    Elapsed,Remaining:TRNLInt64;
begin
 TestBegin('60 Hz snapshot latency during a paced 400 KiB reliable transfer');
 Pair:=TRNLTestHostPair.Create(aInstance,aNetwork);
 try
  Pair.Client.OutgoingBandwidthLimit:=1000000;
  if not Check(Pair.Connect,'the paced link connects') then begin
   exit;
  end;
  Pair.ClientPeer.Channels[0].SendMessageRawByteString(TRNLRawByteString(StringOfChar('f',400*1024)));
  Pair.Pump(25);
  Pair.ClientPeer.Channels[0].Priority:=2;
  Pair.ClientPeer.Channels[2].Priority:=0;
  FillChar(Samples,SizeOf(Samples),#0);
  Start:=aInstance.Time;

  // The incomplete file produces no receive event during this sample.
  for Frame:=1 to Frames do begin
   Sent:=aInstance.Time;
   Pair.ClientPeer.Channels[2].SendMessageRawByteString('snapshot');
   if not Check(Pair.PumpUntilServerReceived(Frame,200,Elapsed) and
                (Pair.ServerReceivedMessages.Count=Frame),'a snapshot overtakes the transfer') then begin
    exit;
   end;
   Elapsed:=TRNLTime.RelativeDifference(aInstance.Time,Sent);
   Index:=Frame;
   while (Index>1) and (Samples[Index-1]>Elapsed) do begin
    Samples[Index]:=Samples[Index-1];
    dec(Index);
   end;
   Samples[Index]:=Elapsed;
   Remaining:=((Frame*1000) div Frames)-TRNLTime.RelativeDifference(aInstance.Time,Start);
   if Remaining>0 then begin
    Pair.Pump(Remaining);
   end;
  end;

  // A bounded tail is more useful here than a low average hiding occasional stalls.
  Info('snapshot P95 '+TRNLRawByteString(IntToStr(Samples[57]))+' ms, P99 '+
       TRNLRawByteString(IntToStr(Samples[60]))+' ms');
  CheckAtMostInt64(Samples[57],60,'the 95th percentile stays within 60 ms');
  CheckAtMostInt64(Samples[60],150,'the 99th percentile stays within 150 ms');
  CheckEqualsInt64(Pair.ClientPeer.Channels[0].PendingMessages,1,'file fragments remain in flight');
  Pair.Client.OutgoingBandwidthLimit:=0;
  Pair.Pump(300);
  CheckEqualsInt64(Pair.ServerReceivedMessages.Count,Frames+1,'the background transfer also completes');
 finally
  Pair.Free;
  TestEnd;
 end;
end;

// Equal priority channels share capacity by serialized bytes, independent of message count.
procedure TestChannelWeights(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
var Pair:TRNLTestHostPair;
    Small,Large:TRNLRawByteString;
    Index,SmallBytes,LargeBytes:TRNLSizeInt;
begin
 TestBegin('weighted channels with unequal block sizes');
 Pair:=TRNLTestHostPair.Create(aInstance,aNetwork);
 try
  Pair.Client.OutgoingBandwidthLimit:=480000;
  if not Check(Pair.Connect,'the shared link connects') then begin
   exit;
  end;
  Pair.ClientPeer.Channels[2].Weight:=1;
  Pair.ClientPeer.Channels[3].Weight:=3;
  Small:=TRNLRawByteString(StringOfChar('s',300));
  Large:=TRNLRawByteString(StringOfChar('l',600));
  for Index:=1 to 200 do begin
   Pair.ClientPeer.Channels[2].SendMessageRawByteString(Small);
   Pair.ClientPeer.Channels[3].SendMessageRawByteString(Large);
  end;

  // Both sources have more than enough backlog to stay active throughout the sample.
  Pair.Pump(800);
  SmallBytes:=0;
  LargeBytes:=0;
  for Index:=0 to Pair.ServerReceivedMessages.Count-1 do begin
   if Pair.ServerReceivedMessages[Index]=string(Small) then begin
    inc(SmallBytes,length(Small));
   end else if Pair.ServerReceivedMessages[Index]=string(Large) then begin
    inc(LargeBytes,length(Large));
   end;
  end;
  CheckAtLeastInt64(SmallBytes,3000,'the lighter channel still makes progress');
  CheckAtLeastInt64(LargeBytes,(SmallBytes*5) div 2,'the heavier channel earns its weight');
  CheckAtMostInt64(LargeBytes,(SmallBytes*7) div 2,'the heavier channel cannot monopolize capacity');
 finally
  Pair.Free;
  TestEnd;
 end;
end;

// A step in each direction exercises loss and recovery on an unreliable-only link.
procedure TestCapacitySteps(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
const Fast=100000000 div 8;
      Slow=500000 div 8;
      ServerPort=18640;
var Link:TRNLTestNetworkBottleneck;
    Address:TRNLAddress;
    Pair:TRNLTestHostPair;
    Payload:TRNLRawByteString;
    LinkIndex:TRNLSizeInt;
    Initial,Reduced,Recovered:TRNLUInt32;

 // The offered load exceeds the slow path without requiring a 100 Mbit/s test machine.
 function Sample(const aCycles:TRNLSizeInt):TRNLUInt32;
 var Cycle,Index:TRNLSizeInt;
 begin
  for Cycle:=1 to aCycles do begin
   for Index:=1 to 5 do begin
    Pair.ClientPeer.Channels[2].SendMessageRawByteString(Payload);
   end;
   Pair.Pump(10);
  end;
  result:=Pair.ClientPeer.CongestionControlRate;
 end;

begin
 TestBegin('capacity steps from 100 Mbit/s to 500 kbit/s and back');
 Link:=TRNLTestNetworkBottleneck.Create(aInstance,aNetwork);
 try
  Pair:=TRNLTestHostPair.Create(aInstance,Link,ServerPort,ServerPort+1);
  try
   Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   Pair.Client.CongestionControl:=true;
   Pair.Client.MaximumOutgoingUnreliableMessageAge:=120;
   if not Check(Pair.Connect,'the stepped link connects') then begin
    exit;
   end;

   // The bottleneck changes without resetting any of the peer measurements.
   Payload:=TRNLRawByteString(StringOfChar('u',700));
   Link.AddressSetHost(Address,'127.0.0.1');
   Address.Port:=ServerPort;
   LinkIndex:=Link.AddLink(Address,Fast,0,100);
   Initial:=Sample(100);
   Link.SetDrainRate(LinkIndex,Slow);
   Reduced:=Sample(220);
   Link.SetDrainRate(LinkIndex,Fast);
   Recovered:=Sample(220);
   Info('sender rates in bit/s '+TRNLRawByteString(IntToStr(Initial))+' / '+
        TRNLRawByteString(IntToStr(Reduced))+' / '+TRNLRawByteString(IntToStr(Recovered)));
   CheckAtMostInt64(Reduced,(Initial*3) div 4,'the sender backs off on the slower path');
   CheckAtLeastInt64(Recovered,(Reduced*5) div 4,'the sender recovers after the queue clears');
  finally
   Pair.Free;
  end;
 finally
  Link.Free;
  TestEnd;
 end;
end;

// Equal shares should translate into comparable delivered traffic across paths of different lengths.
procedure TestEightPeers(const aInstance:TRNLInstance;const aNetwork:TRNLNetwork);
const Count=8;
      Port=18710;
type // One independent host per client.
     TClients=array[1..Count] of TRNLHost;
     // Delivered application messages by destination.
     TCounts=array[1..Count] of TRNLSizeInt;
var Clients:TClients;
    Received:TCounts;
    Server:TRNLHost;
    Link:TRNLTestNetworkBottleneck;
    Destination:TRNLAddress;
    Event:TRNLHostEvent;
    Index,Connected,Smallest,Largest:TRNLSizeInt;
    Payload:TRNLRawByteString;

 // All hosts run on the same thread, with separate service rounds for each destination.
 procedure Pump(const aMilliseconds:TRNLInt64);
 var Deadline:TRNLTime;
     ClientIndex:TRNLSizeInt;
 begin
  Deadline:=aInstance.Time+aMilliseconds;
  repeat
   while Server.Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
    if Event.Type_=RNL_HOST_EVENT_TYPE_PEER_CONNECT then begin
     inc(Connected);
    end;
   end;
   for ClientIndex:=1 to Count do begin
    while Clients[ClientIndex].Service(Event,0)=RNL_HOST_SERVICE_STATUS_EVENT do begin
     if Event.Type_=RNL_HOST_EVENT_TYPE_PEER_RECEIVE then begin
      inc(Received[ClientIndex]);
     end;
    end;
   end;
   Sleep(1);
  until aInstance.Time>=Deadline;
 end;

begin
 TestBegin('eight peers share bandwidth across different propagation delays');
 FillChar(Clients,SizeOf(Clients),#0);
 FillChar(Received,SizeOf(Received),#0);
 Connected:=0;
 Event.Initialize;
 Link:=TRNLTestNetworkBottleneck.Create(aInstance,aNetwork);
 try
  Server:=TRNLHost.Create(aInstance,Link);
  try
   Server.Address.Host:=RNL_HOST_ANY;
   Server.Address.Port:=Port;
   Server.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
   Link.AddressSetHost(Destination,'127.0.0.1');
   Destination.Port:=Port;

   // Each downstream path adds another ten milliseconds to the round trip.
   for Index:=1 to Count do begin
    Clients[Index]:=TRNLHost.Create(aInstance,Link);
    Clients[Index].Address.Host:=RNL_HOST_ANY;
    Clients[Index].Address.Port:=Port+Index;
    Clients[Index].DatagramAckMode:=TRNLProtocolExtensionMode.Required;
    Clients[Index].Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
    Clients[Index].Connect(Destination,1);
   end;
   Pump(500);
   if not CheckEqualsInt64(Connected,Count,'all clients connected') then begin
    exit;
   end;
   for Index:=1 to Count do begin
    Destination.Port:=Port+Index;
    Check(Link.AddLink(Destination,12500000,0,0,Index*10)>=0,'a dedicated downstream path is present');
   end;

   // The server stays saturated until the end of the observation interval.
   Server.OutgoingBandwidthLimit:=960000;
   Payload:=TRNLRawByteString(StringOfChar('p',600));
   for Index:=1 to 100 do begin
    Server.BroadcastMessageRawByteString(0,Payload);
   end;
   Pump(2000);
   Smallest:=Received[1];
   Largest:=Received[1];
   for Index:=2 to Count do begin
    if Received[Index]<Smallest then begin
     Smallest:=Received[Index];
    end;
    if Received[Index]>Largest then begin
     Largest:=Received[Index];
    end;
   end;
   Info('messages per peer '+TRNLRawByteString(IntToStr(Smallest))+' to '+TRNLRawByteString(IntToStr(Largest)));
   CheckAtLeastInt64(Smallest,12,'all clients receive payload');
   CheckAtMostInt64(Largest,Smallest*2,'different path delays do not starve a client');
  finally
   Event.Free;
   for Index:=1 to Count do begin
    Clients[Index].Free;
   end;
   Server.Free;
  end;
 finally
  Link.Free;
  TestEnd;
 end;
end;

// Non-byte-aligned values, a full-width field and truncated state deltas share a single buffer.
procedure TestSerialization;
const BufferSize=24;
type // The sentinel byte after the bit stream detects overrun.
     TStorage=array[0..BufferSize] of TRNLUInt8;
var Writer:TRNLBitWriter;
    Reader:TRNLBitReader;
    Storage:TStorage;
    Previous,Current,Output:TRNLRawByteString;
    Value:TRNLUInt64;
    Mark:TRNLSizeUInt;
begin
 TestBegin('bounded bit fields and delta serialization');
 try
  FillChar(Storage,SizeOf(Storage),#$ff);
  Writer.Initialize(@Storage[0],BufferSize);
  Check(Writer.WriteBits(5,3) and Writer.WriteBits(6,5),'two fields share one byte');
  CheckEqualsInt64(Storage[0],$35,'bit order is independent of host byte order');
  Check(not Writer.WriteBits(8,3),'out-of-range values are rejected');
  Check(Writer.WriteDelta(17,17,5) and Writer.WriteDelta(0,High(TRNLUInt64),64),'unaligned full-width delta');
  Previous:='abcd';
  Current:='aBcd';
  Check(Writer.WriteDeltaBytes(@Previous[1],@Current[1],4),'a single changed byte');
  CheckEqualsInt64(Writer.BitCount,86,'one flag per byte plus one changed byte');
  CheckEqualsInt64(Writer.ByteCount,11,'partial final byte is included');
  CheckEqualsInt64(Storage[10] and $c0,0,'unused high bits are clear');

  // Truncation does not partially apply a state.
  Reader.Initialize(@Storage[0],Writer.ByteCount,Writer.BitCount-1);
  Check(Reader.ReadBits(Value,8) and (Value=$35),'the packed byte is readable');
  Check(Reader.ReadDelta(17,Value,5) and (Value=17),'unchanged value');
  Check(Reader.ReadDelta(0,Value,64) and (Value=High(TRNLUInt64)),'changed value');
  Mark:=Reader.Position;
  SetLength(Output,4);
  FillChar(Output[1],4,'-');
  Check(not Reader.ReadDeltaBytes(@Previous[1],@Output[1],4),'truncation is detected');
  Check((Output='----') and (Mark=Reader.Position),'failed reads are atomic');
  Reader.Initialize(@Storage[0],Writer.ByteCount,Writer.BitCount);
  Check(Reader.ReadBits(Value,64) and Reader.ReadBits(Value,10) and
        Reader.ReadDeltaBytes(@Previous[1],@Output[1],4) and (Output=Current),'the complete delta restores the state');
  Check(not Reader.ReadBits(Value,1),'padding is outside the stream');
  Writer.Initialize(@Storage[0],1);
  Check((not Writer.WriteDeltaBytes(@Previous[1],@Current[1],4)) and
        (Writer.BitCount=0) and (Storage[0]=$35),'failed writes leave the destination intact');
 finally
  TestEnd;
 end;
end;

// The same network can be reused after each fixture releases its two sockets.
procedure RunTransportTests;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Watchdog:TRNLTestWatchdog;
begin
 TestSerialization;
 Watchdog:=TRNLTestWatchdog.Create('transport options',120000);
 Instance:=TRNLInstance.Create;
 try
  Network:=TRNLVirtualNetwork.Create(Instance);
  try
   TestNegotiation(Instance,Network);
   TestFutureOffers(Instance,Network);
   TestTransportFeedback(Instance,Network);
   TestReorderedDatagram(Instance,Network);
   TestChannelLimits(Instance,Network);
   TestSnapshotLatency(Instance,Network);
   TestChannelWeights(Instance,Network);
   TestCapacitySteps(Instance,Network);
   TestEightPeers(Instance,Network);
   TestSnapshotTraffic(Instance,Network,true);
   TestSnapshotTraffic(Instance,Network,false);
  finally
   Network.Free;
  end;
 finally
  Instance.Free;
  Watchdog.Free;
 end;
end;

end.
