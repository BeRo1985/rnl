// Optional bounded bit streams for RNL application payloads. Fields are packed least significant
// bit first. Reader and writer share a schema and, for delta fields, the same previous state.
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
unit RNLSerialization;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}
{$booleval off}

interface

uses RNL;

type // A non-owning writer. Every failed field leaves the position and buffer unchanged.
     TRNLBitWriter=record
      private
       fBuffer:PRNLUInt8;
       fCapacity,fPosition:TRNLSizeUInt;
       function GetByteCount:TRNLSizeUInt;
      public
       procedure Initialize(const aBuffer:TRNLPointer;const aBytes:TRNLSizeUInt);
       function WriteBits(const aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
       function WriteDelta(const aPrevious,aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
       function WriteDeltaBytes(const aPrevious,aValue:TRNLPointer;const aBytes:TRNLSizeUInt):boolean;
       property BitCount:TRNLSizeUInt read fPosition;
       property ByteCount:TRNLSizeUInt read GetByteCount;
     end;

     // A reader can restrict the last byte to the exact number of meaningful bits.
     TRNLBitReader=record
      private
       fBuffer:PRNLUInt8;
       fLimit,fPosition:TRNLSizeUInt;
      public
       procedure Initialize(const aBuffer:TRNLPointer;const aBytes:TRNLSizeUInt;
                            const aBits:TRNLSizeUInt=High(TRNLSizeUInt));
       function ReadBits(out aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
       function ReadDelta(const aPrevious:TRNLUInt64;out aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
       function ReadDeltaBytes(const aPrevious,aValue:TRNLPointer;const aBytes:TRNLSizeUInt):boolean;
       property Position:TRNLSizeUInt read fPosition;
     end;

implementation

// A nil pointer or an unrepresentable capacity produces an empty stream.
function CapacityBits(const aBuffer:TRNLPointer;const aBytes:TRNLSizeUInt):TRNLSizeUInt;
begin
 if assigned(aBuffer) and (aBytes<=(High(TRNLSizeUInt) shr 3)) then begin
  result:=aBytes shl 3;
 end else begin
  result:=0;
 end;
end;

// Only values representable in the declared field are accepted.
function Fits(const aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
begin
 result:=(aBits=64) or ((aBits<64) and ((aValue shr aBits)=0));
end;

// The caller retains the buffer for the lifetime of the writer.
procedure TRNLBitWriter.Initialize(const aBuffer:TRNLPointer;const aBytes:TRNLSizeUInt);
begin
 fBuffer:=aBuffer;
 fCapacity:=CapacityBits(aBuffer,aBytes);
 fPosition:=0;
end;

// Unused high bits of the last byte are zero.
function TRNLBitWriter.GetByteCount:TRNLSizeUInt;
begin
 result:=(fPosition+7) shr 3;
end;

// Each iteration writes the remaining part of a single byte.
function TRNLBitWriter.WriteBits(const aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
var Left,Shift,Count:TRNLUInt32;
    Value:TRNLUInt64;
    Target:PRNLUInt8;
begin
 result:=Fits(aValue,aBits) and (aBits<=(fCapacity-fPosition));
 if not result then begin
  exit;
 end;

 // Zeroing the next byte on first use also clears padding in a partial last byte.
 Left:=aBits;
 Value:=aValue;
 while Left>0 do begin
  Shift:=fPosition and 7;
  Count:=8-Shift;
  if Count>Left then begin
   Count:=Left;
  end;
  Target:=fBuffer;
  inc(Target,fPosition shr 3);
  if Shift=0 then begin
   Target^:=0;
  end;
  Target^:=Target^ or TRNLUInt8((Value and ((TRNLUInt64(1) shl Count)-1)) shl Shift);
  Value:=Value shr Count;
  inc(fPosition,Count);
  dec(Left,Count);
 end;
end;

// An unchanged value occupies one bit. A changed value follows its flag in full.
function TRNLBitWriter.WriteDelta(const aPrevious,aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
begin
 result:=Fits(aPrevious,aBits) and Fits(aValue,aBits);
 if result then begin
  if aPrevious=aValue then begin
   result:=WriteBits(0,1);
  end else begin
   result:=(aBits<(fCapacity-fPosition)) and WriteBits(1,1) and WriteBits(aValue,aBits);
  end;
 end;
end;

// A preflight pass ensures a short output buffer cannot leave half a delta in the stream.
function TRNLBitWriter.WriteDeltaBytes(const aPrevious,aValue:TRNLPointer;const aBytes:TRNLSizeUInt):boolean;
var Previous,Value:PRNLUInt8;
    Index,Available:TRNLSizeUInt;
begin
 result:=false;
 if (aBytes>(fCapacity-fPosition)) or
    ((aBytes>0) and ((not assigned(aPrevious)) or (not assigned(aValue)))) then begin
  exit;
 end;

 // Each byte needs a flag, and each changed byte needs eight more bits.
 Available:=(fCapacity-fPosition-aBytes) shr 3;
 Previous:=aPrevious;
 Value:=aValue;
 for Index:=1 to aBytes do begin
  if Previous^<>Value^ then begin
   if Available=0 then begin
    exit;
   end;
   dec(Available);
  end;
  inc(Previous);
  inc(Value);
 end;

 // Byte deltas use exactly the scalar representation.
 Previous:=aPrevious;
 Value:=aValue;
 for Index:=1 to aBytes do begin
  WriteDelta(Previous^,Value^,8);
  inc(Previous);
  inc(Value);
 end;
 result:=true;
end;

// The physical buffer always bounds the declared bit length.
procedure TRNLBitReader.Initialize(const aBuffer:TRNLPointer;const aBytes,aBits:TRNLSizeUInt);
begin
 fBuffer:=aBuffer;
 fLimit:=CapacityBits(aBuffer,aBytes);
 if aBits<fLimit then begin
  fLimit:=aBits;
 end;
 fPosition:=0;
end;

// No aligned word access or lookahead beyond the last byte is needed.
function TRNLBitReader.ReadBits(out aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
var Left,Shift,Count:TRNLUInt32;
    Source:PRNLUInt8;
begin
 aValue:=0;
 result:=(aBits<=64) and (aBits<=(fLimit-fPosition));
 if not result then begin
  exit;
 end;

 // The first byte contributes the low bits regardless of native endianness.
 Left:=aBits;
 while Left>0 do begin
  Shift:=fPosition and 7;
  Count:=8-Shift;
  if Count>Left then begin
   Count:=Left;
  end;
  Source:=fBuffer;
  inc(Source,fPosition shr 3);
  aValue:=aValue or (((TRNLUInt64(Source^) shr Shift) and ((TRNLUInt64(1) shl Count)-1)) shl (aBits-Left));
  inc(fPosition,Count);
  dec(Left,Count);
 end;
end;

// A truncated changed value leaves the flag available for a later read.
function TRNLBitReader.ReadDelta(const aPrevious:TRNLUInt64;out aValue:TRNLUInt64;const aBits:TRNLUInt32):boolean;
var Changed:TRNLUInt64;
begin
 result:=Fits(aPrevious,aBits) and ReadBits(Changed,1);
 if result then begin
  if Changed=0 then begin
   aValue:=aPrevious;
  end else if not ReadBits(aValue,aBits) then begin
   dec(fPosition);
   result:=false;
  end;
 end;
end;

// A dry run keeps the destination intact on truncation. The previous state may be updated in place.
function TRNLBitReader.ReadDeltaBytes(const aPrevious,aValue:TRNLPointer;const aBytes:TRNLSizeUInt):boolean;
var Previous,Value:PRNLUInt8;
    Index:TRNLSizeUInt;
    Probe:TRNLBitReader;
    Decoded:TRNLUInt64;
begin
 result:=false;
 if (aBytes>(fLimit-fPosition)) or
    ((aBytes>0) and ((not assigned(aPrevious)) or (not assigned(aValue)))) then begin
  exit;
 end;

 // The flags alone determine the size of the encoded state.
 Probe:=self;
 for Index:=1 to aBytes do begin
  if not Probe.ReadDelta(0,Decoded,8) then begin
   exit;
  end;
 end;

 // All fields are present.
 Previous:=aPrevious;
 Value:=aValue;
 for Index:=1 to aBytes do begin
  ReadDelta(Previous^,Decoded,8);
  Value^:=TRNLUInt8(Decoded);
  inc(Previous);
  inc(Value);
 end;
 result:=true;
end;

end.
