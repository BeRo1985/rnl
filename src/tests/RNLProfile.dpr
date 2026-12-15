// Linux and FPC measurement of 60 Hz snapshot latency and process costs on a virtual RNL link.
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
program RNLProfile;
{$mode delphi}
{$h+}

uses cthreads,
     SysUtils,
     RNL;

const // Each client has its own one megabit upload and one outstanding file.
      MaximumClients=32;
      FileSize=400*1024;
      FrameRate=60;
      MaximumLatency=10000;
      Port=18890;

type // A bounded histogram retains every sample to the resolution of the RNL clock.
     THistogram=array[0..MaximumLatency] of TRNLInt64;
     // Both endpoints of each measured link run on this process.
     TClient=record
      Host:TRNLHost;
      Peer:TRNLPeer;
      LastFrame:TRNLInt64;
     end;
     PClient=^TClient;
     TClients=array[1..MaximumClients] of TClient;
     // Sequence numbers distinguish a gap from two samples of the same snapshot.
     TSnapshot=packed record
      Frame,Sent:TRNLInt64;
     end;
     PSnapshot=^TSnapshot;

var Previous:TMemoryManager;
    Calls:TRNLInt64;

// Process CPU time in microseconds on Linux.
function ProcessClock:TRNLPtrInt; cdecl; external 'c' name 'clock';

// These hooks only count calls to the Pascal heap while the sample is active.
function CountGet(aSize:TRNLPtrUInt):pointer;
begin
 inc(Calls);
 result:=Previous.GetMem(aSize);
end;

// Zero-initialized memory has a separate entry point.
function CountAlloc(aSize:TRNLPtrUInt):pointer;
begin
 inc(Calls);
 result:=Previous.AllocMem(aSize);
end;

// A zero-size reallocation is a release.
function CountResize(var aPointer:pointer;aSize:TRNLPtrUInt):pointer;
begin
 if aSize<>0 then begin
  inc(Calls);
 end;
 result:=Previous.ReallocMem(aPointer,aSize);
end;

// The denominator includes only delivered snapshots. Loss is reported separately.
procedure Run(const aCount,aFrames:TRNLSizeInt);
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Server:TRNLHost;
    Clients:TClients;
    Destination:TRNLAddress;
    Event:TRNLHostEvent;
    Histogram:THistogram;
    FileData:TRNLRawByteString;
    Connected,Index:TRNLSizeInt;
    Delivered,Files,Frame:TRNLInt64;
    CPU,Start,Elapsed:TRNLInt64;
    Before,Heap,HeapEnd:TRNLInt64;
    Manager:TMemoryManager;

 // The first bin at or above the requested rank includes ties.
 function Quantile(const aPerMille:TRNLInt64):TRNLSizeInt;
 var Bin:TRNLSizeInt;
     Sum:TRNLInt64;
 begin
  Sum:=0;
  for Bin:=0 to MaximumLatency do begin
   inc(Sum,Histogram[Bin]);
   if Sum*1000>=Delivered*aPerMille then begin
    result:=Bin;
    exit;
   end;
  end;
  raise Exception.Create('Invalid histogram');
 end;

 // Both the sending and receiving work count toward the cost of each link.
 procedure Pump;
 var ClientIndex:TRNLSizeInt;
     Client:PClient;
     Snapshot:PSnapshot;
     Delay:TRNLInt64;
     Status:TRNLHostServiceStatus;
 begin
  for ClientIndex:=1 to aCount do begin
   repeat
    Status:=Clients[ClientIndex].Host.Service(Event,0);
    if (Status=RNL_HOST_SERVICE_STATUS_ERROR) or
       ((Status=RNL_HOST_SERVICE_STATUS_EVENT) and (Event.Type_=RNL_HOST_EVENT_TYPE_PEER_DISCONNECT)) then begin
     raise Exception.Create('Client disconnected');
    end;
   until Status<>RNL_HOST_SERVICE_STATUS_EVENT;
  end;

  // A file completion is independent of the snapshot sequence.
  repeat
   Status:=Server.Service(Event,0);
   if Status=RNL_HOST_SERVICE_STATUS_ERROR then begin
    raise Exception.Create('Server service failed');
   end;
   if Status=RNL_HOST_SERVICE_STATUS_EVENT then begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_CONNECT:begin
      inc(Connected);
     end;
     RNL_HOST_EVENT_TYPE_PEER_DISCONNECT:begin
      raise Exception.Create('Server disconnected');
     end;
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      if Event.Channel=0 then begin
       if Event.Message.DataLength<>FileSize then begin
        raise Exception.Create('Incomplete file');
       end;
       inc(Files);
      end else begin
       ClientIndex:=Event.Peer.Address^.Port-Port;
       if (ClientIndex<1) or (ClientIndex>aCount) or (Event.Message.DataLength<>SizeOf(TSnapshot)) then begin
        raise Exception.Create('Invalid snapshot');
       end;
       Client:=@Clients[ClientIndex];
       Snapshot:=PSnapshot(Event.Message.Data);
       Delay:=TRNLInt64(TRNLUInt64(Instance.Time))-Snapshot^.Sent;
       if (Snapshot^.Frame<=Client^.LastFrame) or (Delay<0) or (Delay>MaximumLatency) then begin
        raise Exception.Create('Invalid sequence or sample outside histogram');
       end;
       Client^.LastFrame:=Snapshot^.Frame;
       inc(Histogram[Delay]);
       inc(Delivered);
      end;
     end;
    end;
   end;
  until Status<>RNL_HOST_SERVICE_STATUS_EVENT;
 end;

 // The transfer is replenished as soon as the previous file leaves the queue.
 procedure SendFrame;
 var ClientIndex:TRNLSizeInt;
     Peer:TRNLPeer;
     Snapshot:TSnapshot;
 begin
  Snapshot.Frame:=Frame;
  for ClientIndex:=1 to aCount do begin
   Peer:=Clients[ClientIndex].Peer;
   if Peer.Channels[0].PendingMessages=0 then begin
    Peer.Channels[0].SendMessageRawByteString(FileData);
   end;
   Snapshot.Sent:=TRNLInt64(TRNLUInt64(Instance.Time));
   Peer.Channels[2].SendMessageData(@Snapshot,SizeOf(Snapshot));
  end;
 end;

 // Hosts and the input file already exist when the baseline heap is sampled.
 procedure Connect;
 var ClientIndex:TRNLSizeInt;
     Client:PClient;
     Deadline:TRNLTime;
 begin
  Server:=TRNLHost.Create(Instance,Network);
  Server.Address^.Port:=Port;
  Server.MaximumCountPeers:=aCount;
  Server.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
  Server.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
  Destination:=Server.Address^;
  for ClientIndex:=1 to aCount do begin
   Client:=@Clients[ClientIndex];
   Client^.Host:=TRNLHost.Create(Instance,Network);
   Client^.Host.Address^.Port:=Port+ClientIndex;
   Client^.Host.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
   Client^.Host.OutgoingBandwidthLimit:=1000000;
   Client^.Host.Start(RNL_HOST_ADDRESS_FAMILY_WORK_MODE_IPV4_ONLY);
  end;

  // Allocation of peer state includes both ends of each connection.
  Before:=GetFPCHeapStatus.CurrHeapUsed;
  for ClientIndex:=1 to aCount do begin
   Client:=@Clients[ClientIndex];
   Client^.Peer:=Client^.Host.Connect(Destination,3);
  end;
  Deadline:=Instance.Time+5000;
  while (Connected<aCount) and (Instance.Time<Deadline) do begin
   Pump;
   Sleep(1);
  end;
  if Connected<>aCount then begin
   raise Exception.Create('Handshake timeout');
  end;
  for ClientIndex:=1 to aCount do begin
   Client:=@Clients[ClientIndex];
   Client^.Peer.Channels[0].Priority:=2;
   Client^.Peer.Channels[2].Priority:=0;
  end;
  Heap:=GetFPCHeapStatus.CurrHeapUsed;
 end;

begin
 if (aCount<1) or (aCount>MaximumClients) or (aFrames<60) or (aFrames>10000000) then begin
  raise Exception.Create('Expected 1..32 clients and 60..10000000 frames');
 end;
 FillChar(Clients,SizeOf(TClients),#0);
 FillChar(Histogram,SizeOf(THistogram),#0);
 Connected:=0;
 Delivered:=0;
 Files:=0;
 Event.Initialize;
 Instance:=TRNLInstance.Create;
 Network:=nil;
 Server:=nil;
 try
  Network:=TRNLVirtualNetwork.Create(Instance);
  FileData:=TRNLRawByteString(StringOfChar('x',FileSize));
  Connect;

  // Only the steady traffic loop and final drain contribute to CPU and allocation counts.
  GetMemoryManager(Previous);
  Manager:=Previous;
  Manager.GetMem:=CountGet;
  Manager.AllocMem:=CountAlloc;
  Manager.ReallocMem:=CountResize;
  Calls:=0;
  Frame:=0;
  Start:=TRNLInt64(TRNLUInt64(Instance.Time));
  CPU:=ProcessClock;
  SetMemoryManager(Manager);
  try
   repeat
    Elapsed:=TRNLInt64(TRNLUInt64(Instance.Time))-Start;
    if (Frame<aFrames) and (Elapsed*FrameRate>=Frame*1000) then begin
     inc(Frame);
     SendFrame;
    end;
    Pump;
    Sleep(1);
   until ((Frame=aFrames) and (Delivered=Frame*aCount)) or (Elapsed>((TRNLInt64(aFrames)*1000) div FrameRate)+2000);
  finally
   SetMemoryManager(Previous);
  end;
  CPU:=ProcessClock-CPU;
  HeapEnd:=GetFPCHeapStatus.CurrHeapUsed;

  // The heap delta per endpoint excludes preallocated hosts but includes connection tables.
  if (Delivered=0) or (Frame<>aFrames) or (CPU<0) or (Elapsed<=0) then begin
   raise Exception.Create('No usable sample');
  end;
  writeln('links=',aCount,' frames=',Frame,' delivered=',Delivered,' lost=',Frame*aCount-Delivered,
          ' files=',Files,' p95_ms=',Quantile(950),' p99_ms=',Quantile(990),' p999_ms=',Quantile(999));
  writeln('elapsed_ms=',Elapsed,' process_cpu_us=',CPU,' heap_calls=',Calls,
          ' connected_bytes_per_endpoint=',(Heap-Before) div (2*aCount),
          ' loaded_bytes_per_endpoint=',(HeapEnd-Before) div (2*aCount));
  writeln('cpu_us_per_endpoint_second=',(CPU*1000) div (Elapsed*2*aCount),
          ' heap_calls_per_endpoint_second=',(Calls*1000) div (Elapsed*2*aCount));
 finally
  Event.Free;
  for Index:=1 to aCount do begin
   Clients[Index].Host.Free;
  end;
  Server.Free;
  Network.Free;
  Instance.Free;
 end;
end;

begin
 Run(StrToIntDef(ParamStr(1),1),StrToIntDef(ParamStr(2),12000));
end.
