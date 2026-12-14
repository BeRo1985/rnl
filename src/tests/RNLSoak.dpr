// Long-running virtual link test with an optional accelerated clock for sequence number wraparound.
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
program RNLSoak;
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
     RNL,
     RNLTestHostPair;

// Both runs exercise 60 updates per second, crossing the 16-bit sequence spaces many times per day.
procedure Run(const aSeconds:TRNLInt64;const aAccelerated:boolean);
const ChannelCount=3;
      Rate=60;
type // Expected sequence for each independently ordered channel.
     TReceived=array[0..ChannelCount-1] of TRNLInt64;
var Instance:TRNLInstance;
    Network:TRNLVirtualNetwork;
    Pair:TRNLTestHostPair;
    Event:TRNLHostEvent;
    Start,Deadline:TRNLTime;
    Received:TReceived;
    Tick:TRNLInt64;
    Index:TRNLSizeInt;

 // Every receive event is checked before releasing the associated buffer.
 procedure Service(const aHost:TRNLHost);
 var Status:TRNLHostServiceStatus;
 begin
  repeat
   Status:=aHost.Service(Event,0);
   if Status=RNL_HOST_SERVICE_STATUS_ERROR then begin
    raise Exception.Create('Service failure');
   end;
   if Status=RNL_HOST_SERVICE_STATUS_EVENT then begin
    case Event.Type_ of
     RNL_HOST_EVENT_TYPE_PEER_RECEIVE:begin
      if (Event.Channel>=ChannelCount) or (Event.Message.DataLength<>SizeOf(Tick)) then begin
       raise Exception.Create('Unexpected message');
      end;
      inc(Received[Event.Channel]);
      if PRNLInt64(Event.Message.Data)^<>Received[Event.Channel] then begin
       raise Exception.Create('Sequence mismatch');
      end;
     end;
     RNL_HOST_EVENT_TYPE_PEER_DISCONNECT:begin
      raise Exception.Create('Unexpected disconnect');
     end;
     else begin
      // Bandwidth and MTU reports carry no application data.
     end;
    end;
   end;
  until Status<>RNL_HOST_SERVICE_STATUS_EVENT;
 end;

begin
 Event.Initialize;
 FillChar(Received,SizeOf(Received),#0);
 Instance:=TRNLInstance.Create;
 try
  Network:=TRNLVirtualNetwork.Create(Instance);
  try
   Pair:=TRNLTestHostPair.Create(Instance,Network);
   try
    Pair.Client.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
    Pair.Server.DatagramAckMode:=TRNLProtocolExtensionMode.Required;
    Pair.Client.ReliableSequencedMode:=TRNLProtocolExtensionMode.Required;
    Pair.Server.ReliableSequencedMode:=TRNLProtocolExtensionMode.Required;
    Pair.Client.ChannelTypes[1]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
    Pair.Server.ChannelTypes[1]:=RNL_PEER_RELIABLE_SEQUENCED_CHANNEL;
    if not Pair.Connect then begin
     raise Exception.Create('Handshake failed');
    end;

    // Fixed queue budgets turn retained references into a visible failure.
    for Index:=0 to ChannelCount-1 do begin
     Pair.ClientPeer.Channels[Index].MaximumOutgoingMessages:=4;
    end;
    Start:=Instance.Time;
    for Tick:=1 to aSeconds*Rate do begin
     for Index:=0 to ChannelCount-1 do begin
      if not Pair.ClientPeer.Channels[Index].TrySendMessageData(@Tick,SizeOf(Tick)) then begin
       raise Exception.Create('A channel retained outstanding messages');
      end;
     end;

     // An update and the return traffic complete before the next clock step.
     Service(Pair.Client);
     Service(Pair.Server);
     Service(Pair.Client);
     Service(Pair.Server);
     Deadline:=Start+((Tick*1000) div Rate);
     if aAccelerated then begin
      Instance.Time:=Deadline;
      if Instance.Time<Deadline then begin
       raise Exception.Create('The platform clock cannot be advanced');
      end;
     end else begin
      while Instance.Time<Deadline do begin
       Sleep(1);
      end;
     end;
     if (Tick mod (3600*Rate))=0 then begin
      writeln(Tick div Rate,' seconds, ',Pair.ClientPeer.AcknowledgedDatagrams,' datagrams acknowledged'
              {$ifdef fpc},', ',GetFPCHeapStatus.CurrHeapUsed,' heap bytes in use'{$endif});
     end;
    end;

    // The test fails even if the missing packet would have been the last of the run.
    Service(Pair.Client);
    for Index:=0 to ChannelCount-1 do begin
     if (Received[Index]<>(aSeconds*Rate)) or (Pair.ClientPeer.Channels[Index].PendingMessages<>0) then begin
      raise Exception.Create('Incomplete delivery');
     end;
    end;
    writeln('Passed ',aSeconds*Rate,' updates per channel');
   finally
    Event.Free;
    Pair.Free;
   end;
  finally
   Network.Free;
  end;
 finally
  Instance.Free;
 end;
end;

begin
 if (StrToInt64Def(ParamStr(1),86400)<1) or (StrToInt64Def(ParamStr(1),86400)>31536000) then begin
  raise Exception.Create('Duration must be between one second and one year');
 end;
 Run(StrToInt64Def(ParamStr(1),86400),ParamStr(2)='--accelerated');
end.
