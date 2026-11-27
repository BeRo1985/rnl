(******************************************************************************
 *                          RNL TEST TLS SERVER                               *
 ******************************************************************************
 *                        Version 2026-11-27-00-00-0000                       *
 ******************************************************************************
 *                                                                            *
 * A TLS 1.3 server over a byte stream, just complete enough to carry         *
 * TRNLTLS13Client through a handshake and some application data. No socket   *
 * and no thread: the test hands bytes across in whatever pieces it likes,    *
 * which is the point - a client which only works when every record arrives   *
 * in one read works against no real network.                                 *
 *                                                                            *
 * As with the DTLS stubs next door, the interesting part is the wrong        *
 * servers. Every behaviour below which is not marked honest is broken in     *
 * exactly one way, and exists because there is a check in the client which   *
 * it and nothing else in the suite makes fail.                               *
 *                                                                            *
 * Not an anchor: the key schedule, the record layer and the transcript here  *
 * are RNL's own, so a completed handshake says the two halves agree and      *
 * nothing more. What says they agree with anybody else is RFC 8448 in the    *
 * self tests and src/tools/tlsprobe.dpr against OpenSSL and real servers.    *
 *                                                                            *
 ******************************************************************************)
unit RNLTestTLSServer;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}

interface

uses SysUtils,
     Classes,
     RNL,
     RNLTestCertificates,
     RNLTestDTLSServer;

type TRNLTestTLS13ServerBehaviour=
      (
       // Honest: x25519, TLS_AES_128_GCM_SHA256, a dummy change_cipher_spec after the ServerHello the
       // way every real server sends one, and the encrypted flight in one record
       RNL_TEST_TLS13_SERVER_CORRECT,
       // Honest, with TLS_CHACHA20_POLY1305_SHA256
       RNL_TEST_TLS13_SERVER_CHACHA20,
       // Honest, with TLS_AES_256_GCM_SHA384, so that the transcript and the key schedule run on
       // SHA-384
       RNL_TEST_TLS13_SERVER_AES256,
       // Honest, on secp256r1 rather than x25519
       RNL_TEST_TLS13_SERVER_SECP256R1,
       // Honest: a HelloRetryRequest with a cookie first, the real ServerHello after the second
       // ClientHello brought the cookie back
       RNL_TEST_TLS13_SERVER_HELLO_RETRY_WITH_COOKIE,
       // Honest, with every byte of every handshake message in a record of its own
       RNL_TEST_TLS13_SERVER_ONE_BYTE_RECORDS,
       // Honest, with every protected record padded with zeros behind its content type
       RNL_TEST_TLS13_SERVER_PADDED_RECORDS,
       // Honest: asks for a client certificate, which the client has to answer with an empty one
       RNL_TEST_TLS13_SERVER_REQUESTS_CLIENT_CERTIFICATE,
       // Honest: after the handshake a NewSessionTicket and a KeyUpdate which asks for one back,
       // and its application data under the new keys
       RNL_TEST_TLS13_SERVER_TICKET_AND_KEY_UPDATE,
       // A 1.2 ServerHello: no supported_versions
       RNL_TEST_TLS13_SERVER_TLS12_ONLY,
       // A session id echo which is not what the client sent
       RNL_TEST_TLS13_SERVER_WRONG_SESSION_ID_ECHO,
       // TLS_AES_128_CCM_SHA256, which nobody offered
       RNL_TEST_TLS13_SERVER_UNOFFERED_CIPHER_SUITE,
       // An extension in the ServerHello which the ClientHello did not have
       RNL_TEST_TLS13_SERVER_UNSOLICITED_SERVER_HELLO_EXTENSION,
       // A HelloRetryRequest asking for a group the client already sent a share for
       RNL_TEST_TLS13_SERVER_HELLO_RETRY_FOR_OFFERED_GROUP,
       // A HelloRetryRequest with neither a group nor a cookie in it, which changes nothing
       RNL_TEST_TLS13_SERVER_HELLO_RETRY_EMPTY,
       // A second HelloRetryRequest after the first was answered
       RNL_TEST_TLS13_SERVER_SECOND_HELLO_RETRY,
       // max_fragment_length in the EncryptedExtensions, which was never asked for
       RNL_TEST_TLS13_SERVER_UNSOLICITED_ENCRYPTED_EXTENSION,
       // An ALPN answer naming a protocol which was not in the list
       RNL_TEST_TLS13_SERVER_UNOFFERED_PROTOCOL,
       // A CertificateVerify over something other than the transcript
       RNL_TEST_TLS13_SERVER_BAD_CERTIFICATE_VERIFY,
       // A good ECDSA signature labelled rsa_pkcs1_sha256, which RFC 8446 rules out of the
       // CertificateVerify
       RNL_TEST_TLS13_SERVER_PKCS1_CERTIFICATE_VERIFY,
       // A leaf signed by a key which is not the intermediate's
       RNL_TEST_TLS13_SERVER_UNTRUSTED_CERTIFICATE,
       // Its Finished one bit off
       RNL_TEST_TLS13_SERVER_WRONG_VERIFY_DATA,
       // The Certificate before the EncryptedExtensions
       RNL_TEST_TLS13_SERVER_MESSAGES_OUT_OF_ORDER,
       // The EncryptedExtensions in the clear, where it has to be protected
       RNL_TEST_TLS13_SERVER_PLAINTEXT_AFTER_SERVER_HELLO,
       // The ServerHello and the first bytes of the next message in one record, which straddles the
       // change of keys
       RNL_TEST_TLS13_SERVER_HANDSHAKE_SPANS_KEY_CHANGE,
       // A protected record with one bit of its tag turned over
       RNL_TEST_TLS13_SERVER_BAD_RECORD_TAG,
       // A record header claiming more than RFC 8446 allows
       RNL_TEST_TLS13_SERVER_OVERSIZED_RECORD,
       // handshake_failure where the ServerHello should be
       RNL_TEST_TLS13_SERVER_FATAL_ALERT,
       // close_notify in the middle of the handshake
       RNL_TEST_TLS13_SERVER_CLOSE_NOTIFY_IN_HANDSHAKE,
       // Application data before its Finished
       RNL_TEST_TLS13_SERVER_APPLICATION_DATA_BEFORE_FINISHED,
       // A change_cipher_spec after the handshake is over
       RNL_TEST_TLS13_SERVER_CHANGE_CIPHER_SPEC_AFTER_HANDSHAKE,
       // A KeyUpdate whose request field is neither 0 nor 1
       RNL_TEST_TLS13_SERVER_INVALID_KEY_UPDATE
      );

     TRNLTestTLS13Server=class
      private
       fBehaviour:TRNLTestTLS13ServerBehaviour;
       fRandomGenerator:TRNLRandomGenerator;
       fCipherSuite:TRNLUInt16;
       fGroup:TRNLUInt16;
       fHashSize:TRNLSizeInt;
       fServerRandom:array[0..31] of TRNLUInt8;
       fSessionID:array[0..31] of TRNLUInt8;
       fSessionIDSize:TRNLSizeInt;
       fX25519PublicKey:TRNLKey;
       fX25519PrivateKey:TRNLKey;
       fSecp256r1PrivateKey:array[0..TRNLP256.ElementSize-1] of TRNLUInt8;
       fSecp256r1PublicKey:array[0..TRNLP256.PointSize-1] of TRNLUInt8;
       fClientOfferedProtocol:boolean;
       fTranscript:TRNLTLS13Transcript;
       fKeySchedule:TRNLDTLS13KeySchedule;
       fReadAEAD:TRNLTLS13AEAD;
       fWriteAEAD:TRNLTLS13AEAD;
       fIncoming:TRNLUInt8DynamicArray;
       fIncomingSize:TRNLSizeInt;
       fOutgoing:TRNLUInt8DynamicArray;
       fOutgoingSize:TRNLSizeInt;
       fReceived:TRNLRawByteString;
       fCountClientHellos:TRNLSizeInt;
       fSentHelloRetry:boolean;
       fClientHelloHadCookie:boolean;
       fHandshakeComplete:boolean;
       fClientSentEmptyCertificate:boolean;
       fClientAnsweredKeyUpdate:boolean;
       fClientClosed:boolean;
       fClientSentProtected:boolean;
       fSawFailure:boolean;
       fAlertFromClient:TRNLInt32;
       procedure Append(var aBuffer:TRNLUInt8DynamicArray;var aSize:TRNLSizeInt;
                        const aData;const aDataSize:TRNLSizeInt);
       procedure EmitPlain(const aContentType:TRNLUInt8;const aData;const aDataSize:TRNLSizeInt);
       procedure EmitProtected(const aContentType:TRNLUInt8;const aData;const aDataSize:TRNLSizeInt);
       procedure EmitHandshake(const aMessageType:TRNLUInt8;const aBody;const aBodySize:TRNLSizeInt;
                               const aProtected:boolean);
       function BuildMessage(const aMessageType:TRNLUInt8;const aBody;const aBodySize:TRNLSizeInt):TRNLUInt8DynamicArray;
       procedure SendHelloRetryRequest(const aWithGroup,aWithCookie:boolean);
       function SendServerHelloAndFlight(const aClientShare;const aClientShareSize:TRNLSizeInt):boolean;
       procedure HandleClientHello(const aMessage;const aMessageSize:TRNLSizeInt);
       procedure HandleProtectedHandshake(const aContent;const aContentSize:TRNLSizeInt);
       procedure AfterHandshake;
       procedure ProcessRecords;
      public
       constructor Create(const aBehaviour:TRNLTestTLS13ServerBehaviour;
                          const aRandomGenerator:TRNLRandomGenerator); reintroduce;
       destructor Destroy; override;
       procedure ProcessIncoming(const aData;const aDataSize:TRNLSizeInt);
       function PopOutgoing(out aData;const aMaximumDataSize:TRNLSizeInt):TRNLSizeInt;
       function OutgoingSize:TRNLSizeInt;
       function Send(const aData:TRNLRawByteString):boolean;
       procedure SendCloseNotify;
       // Everything the client sent as application data so far, and taken out
       function TakeReceived:TRNLRawByteString;
       property CipherSuite:TRNLUInt16 read fCipherSuite;
       property CountClientHellos:TRNLSizeInt read fCountClientHellos;
       property ClientHelloHadCookie:boolean read fClientHelloHadCookie;
       property HandshakeComplete:boolean read fHandshakeComplete;
       property ClientSentEmptyCertificate:boolean read fClientSentEmptyCertificate;
       property ClientAnsweredKeyUpdate:boolean read fClientAnsweredKeyUpdate;
       property ClientClosed:boolean read fClientClosed;
       // Whether something the client sent did not add up for this stub - which in an honest run
       // has to stay false
       property SawFailure:boolean read fSawFailure;
       // The last alert description the client sent, -1 for none
       property AlertFromClient:TRNLInt32 read fAlertFromClient;
     end;

const RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED=TRNLRawByteString('http/1.1');
      RNL_TEST_TLS13_SERVER_COOKIE=TRNLRawByteString('a cookie, which is whatever the server wants it to be');

implementation

constructor TRNLTestTLS13Server.Create(const aBehaviour:TRNLTestTLS13ServerBehaviour;
                                       const aRandomGenerator:TRNLRandomGenerator);
begin
 inherited Create;
 fBehaviour:=aBehaviour;
 fRandomGenerator:=aRandomGenerator;
 fAlertFromClient:=-1;
 case fBehaviour of
  RNL_TEST_TLS13_SERVER_CHACHA20:begin
   fCipherSuite:=TRNLTLS13CipherSuite.CHACHA20_POLY1305_SHA256;
  end;
  RNL_TEST_TLS13_SERVER_AES256:begin
   fCipherSuite:=TRNLTLS13CipherSuite.AES_256_GCM_SHA384;
  end;
  else begin
   fCipherSuite:=TRNLTLS13CipherSuite.AES_128_GCM_SHA256;
  end;
 end;
 if fBehaviour=RNL_TEST_TLS13_SERVER_SECP256R1 then begin
  fGroup:=TRNLDTLS13ClientHello.GROUP_SECP256R1;
 end else begin
  fGroup:=TRNLDTLS13ClientHello.GROUP_X25519;
 end;
 fHashSize:=TRNLTLS13CipherSuite.Descriptor(fCipherSuite).HashSize;
 fRandomGenerator.GetRandomBytes(fServerRandom,SizeOf(fServerRandom));
 TRNLX25519.GeneratePublicPrivateKeyPair(fRandomGenerator,fX25519PublicKey,fX25519PrivateKey);
 TRNLP256.GenerateKeyPair(fRandomGenerator,fSecp256r1PrivateKey,fSecp256r1PublicKey);
end;

destructor TRNLTestTLS13Server.Destroy;
begin
 fReadAEAD.Clear;
 fWriteAEAD.Clear;
 fKeySchedule.Clear;
 inherited Destroy;
end;

procedure TRNLTestTLS13Server.Append(var aBuffer:TRNLUInt8DynamicArray;var aSize:TRNLSizeInt;
                                     const aData;const aDataSize:TRNLSizeInt);
begin
 if aDataSize>0 then begin
  if (aSize+aDataSize)>length(aBuffer) then begin
   SetLength(aBuffer,(aSize+aDataSize)*2+4096);
  end;
  Move(aData,aBuffer[aSize],aDataSize);
  inc(aSize,aDataSize);
 end;
end;

procedure TRNLTestTLS13Server.EmitPlain(const aContentType:TRNLUInt8;const aData;const aDataSize:TRNLSizeInt);
var Header:array[0..4] of TRNLUInt8;
    Offset,ChunkSize:TRNLSizeInt;
begin
 Offset:=0;
 repeat
  ChunkSize:=aDataSize-Offset;
  if (fBehaviour=RNL_TEST_TLS13_SERVER_ONE_BYTE_RECORDS) and (ChunkSize>1) then begin
   ChunkSize:=1;
  end;
  Header[0]:=aContentType;
  Header[1]:=3;
  Header[2]:=3;
  Header[3]:=TRNLUInt8(ChunkSize shr 8);
  Header[4]:=TRNLUInt8(ChunkSize);
  Append(fOutgoing,fOutgoingSize,Header,SizeOf(Header));
  Append(fOutgoing,fOutgoingSize,PRNLUInt8Array(@aData)^[Offset],ChunkSize);
  inc(Offset,ChunkSize);
 until Offset>=aDataSize;
end;

procedure TRNLTestTLS13Server.EmitProtected(const aContentType:TRNLUInt8;const aData;const aDataSize:TRNLSizeInt);
var Inner:TRNLUInt8DynamicArray;
    Buffer:array[0..TRNLTLS13Record.MaximumRecordSize-1] of TRNLUInt8;
    Offset,ChunkSize,Size,Padding:TRNLSizeInt;
begin
 Offset:=0;
 repeat
  ChunkSize:=aDataSize-Offset;
  // Only handshake content may be cut this fine: RFC 8446 section 5.1 forbids an alert to be split
  // across records, and a stub which did that would be testing the client against a broken server
  if (fBehaviour=RNL_TEST_TLS13_SERVER_ONE_BYTE_RECORDS) and (ChunkSize>1) and
     (aContentType=TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE) then begin
   ChunkSize:=1;
  end;
  if ChunkSize>TRNLTLS13Record.MaximumPlainTextSize then begin
   ChunkSize:=TRNLTLS13Record.MaximumPlainTextSize;
  end;
  if fBehaviour=RNL_TEST_TLS13_SERVER_PADDED_RECORDS then begin
   // Protect writes no padding, so the padded inner plaintext is laid out here and sealed by hand:
   // content, type, then zeros
   Padding:=37;
   Inner:=nil;
   SetLength(Inner,ChunkSize+1+Padding);
   FillChar(Inner[0],length(Inner),#0);
   if ChunkSize>0 then begin
    Move(PRNLUInt8Array(@aData)^[Offset],Inner[0],ChunkSize);
   end;
   Inner[ChunkSize]:=aContentType;
   Size:=length(Inner);
   Buffer[0]:=TRNLTLS13Record.CONTENT_TYPE_APPLICATION_DATA;
   Buffer[1]:=3;
   Buffer[2]:=3;
   Buffer[3]:=TRNLUInt8((Size+TRNLTLS13AEAD.TagSize) shr 8);
   Buffer[4]:=TRNLUInt8(Size+TRNLTLS13AEAD.TagSize);
   fWriteAEAD.Seal(Buffer[5],Buffer[5+Size],Buffer[0],5,Inner[0],Size);
   Append(fOutgoing,fOutgoingSize,Buffer,5+Size+TRNLTLS13AEAD.TagSize);
  end else begin
   if TRNLTLS13Record.Protect(Buffer,Size,SizeOf(Buffer),fWriteAEAD,aContentType,
                              PRNLUInt8Array(@aData)^[Offset],ChunkSize) then begin
    if fBehaviour=RNL_TEST_TLS13_SERVER_BAD_RECORD_TAG then begin
     Buffer[Size-1]:=Buffer[Size-1] xor 1;
    end;
    Append(fOutgoing,fOutgoingSize,Buffer,Size);
   end;
  end;
  inc(Offset,ChunkSize);
 until Offset>=aDataSize;
end;

function TRNLTestTLS13Server.BuildMessage(const aMessageType:TRNLUInt8;const aBody;const aBodySize:TRNLSizeInt):TRNLUInt8DynamicArray;
begin
 result:=nil;
 SetLength(result,4+aBodySize);
 result[0]:=aMessageType;
 result[1]:=TRNLUInt8(aBodySize shr 16);
 result[2]:=TRNLUInt8(aBodySize shr 8);
 result[3]:=TRNLUInt8(aBodySize);
 if aBodySize>0 then begin
  Move(aBody,result[4],aBodySize);
 end;
end;

procedure TRNLTestTLS13Server.EmitHandshake(const aMessageType:TRNLUInt8;const aBody;const aBodySize:TRNLSizeInt;
                                            const aProtected:boolean);
var Message_:TRNLUInt8DynamicArray;
begin
 Message_:=BuildMessage(aMessageType,aBody,aBodySize);
 fTranscript.Add(Message_[0],length(Message_));
 if aProtected then begin
  EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,Message_[0],length(Message_));
 end else begin
  EmitPlain(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,Message_[0],length(Message_));
 end;
end;

procedure TRNLTestTLS13Server.SendHelloRetryRequest(const aWithGroup,aWithCookie:boolean);
var Body:array[0..511] of TRNLUInt8;
    Writer:TRNLTLSWriter;
    Extensions,Inner,List:TRNLSizeInt;
begin
 Writer.Initialize(Body,SizeOf(Body));
 Writer.WriteUInt16(TRNLTLS13ClientHello.VERSION_TLS12);
 Writer.WriteBytes(TRNLDTLS13ServerHello.HelloRetryRequestRandom,32);
 Inner:=Writer.BeginVector8;
 Writer.WriteBytes(fSessionID,fSessionIDSize);
 Writer.EndVector8(Inner);
 Writer.WriteUInt16(fCipherSuite);
 Writer.WriteUInt8(0);
 Extensions:=Writer.BeginVector16;
 Writer.WriteUInt16(TRNLTLS13ClientHello.EXTENSION_SUPPORTED_VERSIONS);
 Inner:=Writer.BeginVector16;
 Writer.WriteUInt16(TRNLTLS13ClientHello.VERSION_TLS13);
 Writer.EndVector16(Inner);
 if aWithGroup then begin
  Writer.WriteUInt16(TRNLTLS13ClientHello.EXTENSION_KEY_SHARE);
  Inner:=Writer.BeginVector16;
  Writer.WriteUInt16(TRNLDTLS13ClientHello.GROUP_SECP256R1);
  Writer.EndVector16(Inner);
 end;
 if aWithCookie then begin
  Writer.WriteUInt16(TRNLTLS13ClientHello.EXTENSION_COOKIE);
  Inner:=Writer.BeginVector16;
  List:=Writer.BeginVector16;
  Writer.WriteBytes(RNL_TEST_TLS13_SERVER_COOKIE[1],length(RNL_TEST_TLS13_SERVER_COOKIE));
  Writer.EndVector16(List);
  Writer.EndVector16(Inner);
 end;
 Writer.EndVector16(Extensions);
 // The transcript of a retry is message_hash(ClientHello1) followed by the retry itself, which the
 // caller set up before this
 EmitHandshake(TRNLDTLS13Client.TYPE_SERVER_HELLO,Body,Writer.Size,false);
 fSentHelloRetry:=true;
end;

function TRNLTestTLS13Server.SendServerHelloAndFlight(const aClientShare;const aClientShareSize:TRNLSizeInt):boolean;
const ChangeCipherSpec:array[0..0] of TRNLUInt8=(1);
var Body:array[0..4095] of TRNLUInt8;
    Writer:TRNLTLSWriter;
    Extensions,Inner,List,Size,LeafSize:TRNLSizeInt;
    Shared:array[0..TRNLP256.ElementSize-1] of TRNLUInt8;
    SharedKey:TRNLKey;
    Hash:array[0..63] of TRNLUInt8;
    Leaf:PRNLUInt8Array;
    SignedContent:array[0..TRNLDTLS13CertificateVerify.MaximumSignedContentSize-1] of TRNLUInt8;
    SignedSize:TRNLSizeInt;
    Digest:TRNLSHA256Hash;
    R_,S,K:array[0..TRNLTestECDSA.ElementSize-1] of TRNLUInt8;
    Signature:array[0..TRNLTestECDSA.MaximumSignatureSize-1] of TRNLUInt8;
    SignatureSize:TRNLSizeInt;
    VerifyData:array[0..63] of TRNLUInt8;
    ServerHelloMessage,ExtensionsMessage,CertificateMessage:TRNLUInt8DynamicArray;
    Descriptor:TRNLHashDescriptor;
    Alert:array[0..1] of TRNLUInt8;
begin

 result:=false;
 Descriptor:=TRNLTLS13CipherSuite.Descriptor(fCipherSuite);

 // ServerHello
 Writer.Initialize(Body,SizeOf(Body));
 Writer.WriteUInt16(TRNLTLS13ClientHello.VERSION_TLS12);
 Writer.WriteBytes(fServerRandom,32);
 Inner:=Writer.BeginVector8;
 if fBehaviour=RNL_TEST_TLS13_SERVER_WRONG_SESSION_ID_ECHO then begin
  fSessionID[0]:=fSessionID[0] xor 1;
 end;
 Writer.WriteBytes(fSessionID,fSessionIDSize);
 Writer.EndVector8(Inner);
 if fBehaviour=RNL_TEST_TLS13_SERVER_UNOFFERED_CIPHER_SUITE then begin
  Writer.WriteUInt16($1304);
 end else begin
  Writer.WriteUInt16(fCipherSuite);
 end;
 Writer.WriteUInt8(0);
 Extensions:=Writer.BeginVector16;
 if fBehaviour<>RNL_TEST_TLS13_SERVER_TLS12_ONLY then begin
  Writer.WriteUInt16(TRNLTLS13ClientHello.EXTENSION_SUPPORTED_VERSIONS);
  Inner:=Writer.BeginVector16;
  Writer.WriteUInt16(TRNLTLS13ClientHello.VERSION_TLS13);
  Writer.EndVector16(Inner);
 end;
 Writer.WriteUInt16(TRNLTLS13ClientHello.EXTENSION_KEY_SHARE);
 Inner:=Writer.BeginVector16;
 Writer.WriteUInt16(fGroup);
 List:=Writer.BeginVector16;
 if fGroup=TRNLDTLS13ClientHello.GROUP_X25519 then begin
  Writer.WriteBytes(fX25519PublicKey,SizeOf(TRNLKey));
 end else begin
  Writer.WriteBytes(fSecp256r1PublicKey,TRNLP256.PointSize);
 end;
 Writer.EndVector16(List);
 Writer.EndVector16(Inner);
 if fBehaviour=RNL_TEST_TLS13_SERVER_UNSOLICITED_SERVER_HELLO_EXTENSION then begin
  // heartbeat, RFC 6520, which no TLS 1.3 ClientHello asks for
  Writer.WriteUInt16(15);
  Inner:=Writer.BeginVector16;
  Writer.WriteUInt8(1);
  Writer.EndVector16(Inner);
 end;
 Writer.EndVector16(Extensions);
 ServerHelloMessage:=BuildMessage(TRNLDTLS13Client.TYPE_SERVER_HELLO,Body,Writer.Size);
 fTranscript.Add(ServerHelloMessage[0],length(ServerHelloMessage));

 // The handshake secret out of whichever share was chosen
 if fGroup=TRNLDTLS13ClientHello.GROUP_X25519 then begin
  if not (TRNLX25519.GenerateSharedSecretKey(SharedKey,PRNLKey(TRNLPointer(@aClientShare))^,fX25519PrivateKey) and
          fKeySchedule.Initialize(Descriptor) and
          fKeySchedule.DeriveHandshakeSecret(SharedKey,TRNLSizeUInt(SizeOf(TRNLKey)))) then begin
   exit;
  end;
 end else begin
  if not (TRNLP256.SharedSecret(Shared,fSecp256r1PrivateKey,aClientShare,TRNLSizeUInt(aClientShareSize)) and
          fKeySchedule.Initialize(Descriptor) and
          fKeySchedule.DeriveHandshakeSecret(Shared,TRNLSizeUInt(TRNLP256.ElementSize))) then begin
   exit;
  end;
 end;
 fTranscript.Snapshot(Hash);
 if not (fKeySchedule.DeriveHandshakeTrafficSecrets(Hash,fHashSize) and
         fWriteAEAD.Initialize(fCipherSuite,fKeySchedule.ServerHandshakeTrafficSecret,fHashSize) and
         fReadAEAD.Initialize(fCipherSuite,fKeySchedule.ClientHandshakeTrafficSecret,fHashSize)) then begin
  exit;
 end;

 // EncryptedExtensions
 Writer.Initialize(Body,SizeOf(Body));
 Extensions:=Writer.BeginVector16;
 if fClientOfferedProtocol or (fBehaviour=RNL_TEST_TLS13_SERVER_UNOFFERED_PROTOCOL) then begin
  Writer.WriteUInt16(TRNLTLS13ClientHello.EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION);
  Inner:=Writer.BeginVector16;
  List:=Writer.BeginVector16;
  Size:=Writer.BeginVector8;
  if fBehaviour=RNL_TEST_TLS13_SERVER_UNOFFERED_PROTOCOL then begin
   Writer.WriteBytes(TRNLRawByteString('h2')[1],2);
  end else begin
   Writer.WriteBytes(RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED[1],length(RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED));
  end;
  Writer.EndVector8(Size);
  Writer.EndVector16(List);
  Writer.EndVector16(Inner);
 end;
 if fBehaviour=RNL_TEST_TLS13_SERVER_UNSOLICITED_ENCRYPTED_EXTENSION then begin
  // max_fragment_length, RFC 6066 section 4
  Writer.WriteUInt16(1);
  Inner:=Writer.BeginVector16;
  Writer.WriteUInt8(1);
  Writer.EndVector16(Inner);
 end;
 Writer.EndVector16(Extensions);
 ExtensionsMessage:=BuildMessage(TRNLDTLS13Client.TYPE_ENCRYPTED_EXTENSIONS,Body,Writer.Size);

 // Certificate: the leaf and the intermediate of RNLTestCertificates
 if fBehaviour=RNL_TEST_TLS13_SERVER_UNTRUSTED_CERTIFICATE then begin
  Leaf:=PRNLUInt8Array(TRNLPointer(@TRNLTestCertificates.LeafSignedByAStranger[0]));
  LeafSize:=SizeOf(TRNLTestCertificates.LeafSignedByAStranger);
 end else begin
  Leaf:=PRNLUInt8Array(TRNLPointer(@TRNLTestCertificates.Leaf[0]));
  LeafSize:=SizeOf(TRNLTestCertificates.Leaf);
 end;
 Writer.Initialize(Body,SizeOf(Body));
 Writer.WriteUInt8(0);
 Writer.WriteUInt24((3+LeafSize+2)+(3+SizeOf(TRNLTestCertificates.Intermediate)+2));
 Writer.WriteUInt24(LeafSize);
 Writer.WriteBytes(Leaf^[0],LeafSize);
 Writer.WriteUInt16(0);
 Writer.WriteUInt24(SizeOf(TRNLTestCertificates.Intermediate));
 Writer.WriteBytes(TRNLTestCertificates.Intermediate,SizeOf(TRNLTestCertificates.Intermediate));
 Writer.WriteUInt16(0);
 CertificateMessage:=BuildMessage(TRNLDTLS13Client.TYPE_CERTIFICATE,Body,Writer.Size);

 // Out goes the ServerHello, in the clear, and with it whatever this behaviour puts beside it
 if fBehaviour=RNL_TEST_TLS13_SERVER_HANDSHAKE_SPANS_KEY_CHANGE then begin
  SetLength(ServerHelloMessage,length(ServerHelloMessage)+2);
  ServerHelloMessage[length(ServerHelloMessage)-2]:=TRNLDTLS13Client.TYPE_ENCRYPTED_EXTENSIONS;
  ServerHelloMessage[length(ServerHelloMessage)-1]:=0;
 end;
 EmitPlain(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,ServerHelloMessage[0],length(ServerHelloMessage));
 if fBehaviour in [RNL_TEST_TLS13_SERVER_TLS12_ONLY,
                   RNL_TEST_TLS13_SERVER_WRONG_SESSION_ID_ECHO,
                   RNL_TEST_TLS13_SERVER_UNOFFERED_CIPHER_SUITE,
                   RNL_TEST_TLS13_SERVER_UNSOLICITED_SERVER_HELLO_EXTENSION,
                   RNL_TEST_TLS13_SERVER_HANDSHAKE_SPANS_KEY_CHANGE] then begin
  result:=true;
  exit;
 end;
 // The middlebox change_cipher_spec of RFC 8446 appendix D.4
 EmitPlain(TRNLTLS13Record.CONTENT_TYPE_CHANGE_CIPHER_SPEC,ChangeCipherSpec,1);

 if fBehaviour=RNL_TEST_TLS13_SERVER_PLAINTEXT_AFTER_SERVER_HELLO then begin
  EmitPlain(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,ExtensionsMessage[0],length(ExtensionsMessage));
  result:=true;
  exit;
 end;
 if fBehaviour=RNL_TEST_TLS13_SERVER_CLOSE_NOTIFY_IN_HANDSHAKE then begin
  Alert[0]:=1;
  Alert[1]:=0;
  EmitProtected(TRNLTLS13Record.CONTENT_TYPE_ALERT,Alert,2);
  result:=true;
  exit;
 end;
 if fBehaviour=RNL_TEST_TLS13_SERVER_OVERSIZED_RECORD then begin
  Body[0]:=TRNLTLS13Record.CONTENT_TYPE_APPLICATION_DATA;
  Body[1]:=3;
  Body[2]:=3;
  Body[3]:=TRNLUInt8((TRNLTLS13Record.MaximumCipherTextSize+1) shr 8);
  Body[4]:=TRNLUInt8((TRNLTLS13Record.MaximumCipherTextSize+1) and $ff);
  Append(fOutgoing,fOutgoingSize,Body,5);
  result:=true;
  exit;
 end;

 if fBehaviour=RNL_TEST_TLS13_SERVER_MESSAGES_OUT_OF_ORDER then begin
  fTranscript.Add(CertificateMessage[0],length(CertificateMessage));
  EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,CertificateMessage[0],length(CertificateMessage));
  fTranscript.Add(ExtensionsMessage[0],length(ExtensionsMessage));
  EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,ExtensionsMessage[0],length(ExtensionsMessage));
  result:=true;
  exit;
 end;

 fTranscript.Add(ExtensionsMessage[0],length(ExtensionsMessage));
 EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,ExtensionsMessage[0],length(ExtensionsMessage));

 if fBehaviour=RNL_TEST_TLS13_SERVER_REQUESTS_CLIENT_CERTIFICATE then begin
  // An empty context and signature_algorithms, which RFC 8446 section 4.3.2 makes mandatory
  Writer.Initialize(Body,SizeOf(Body));
  Writer.WriteUInt8(0);
  Extensions:=Writer.BeginVector16;
  Writer.WriteUInt16(TRNLTLS13ClientHello.EXTENSION_SIGNATURE_ALGORITHMS);
  Inner:=Writer.BeginVector16;
  List:=Writer.BeginVector16;
  Writer.WriteUInt16(TRNLDTLS13ClientHello.SIGNATURE_ECDSA_SECP256R1_SHA256);
  Writer.EndVector16(List);
  Writer.EndVector16(Inner);
  Writer.EndVector16(Extensions);
  EmitHandshake(TRNLDTLS13Client.TYPE_CERTIFICATE_REQUEST,Body,Writer.Size,true);
 end;

 fTranscript.Add(CertificateMessage[0],length(CertificateMessage));
 EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,CertificateMessage[0],length(CertificateMessage));

 // CertificateVerify over everything up to and including the Certificate
 fTranscript.Snapshot(Hash);
 if fBehaviour=RNL_TEST_TLS13_SERVER_BAD_CERTIFICATE_VERIFY then begin
  Hash[0]:=Hash[0] xor 1;
 end;
 if not TRNLDTLS13CertificateVerify.BuildSignedContent(SignedContent,SignedSize,SizeOf(SignedContent),
                                                       TRNLDTLS13CertificateVerify.ServerContext,
                                                       Hash,fHashSize) then begin
  exit;
 end;
 TRNLSHA256.Process(Digest,SignedContent[0],SignedSize);
 repeat
  fRandomGenerator.GetRandomBytes(K,SizeOf(K));
 until TRNLTestECDSA.Sign(R_,S,RNL_TEST_LEAF_PRIVATE_KEY,K,Digest,SizeOf(Digest));
 if not TRNLTestECDSA.EncodeSignature(Signature,SignatureSize,SizeOf(Signature),R_,S) then begin
  exit;
 end;
 Writer.Initialize(Body,SizeOf(Body));
 if fBehaviour=RNL_TEST_TLS13_SERVER_PKCS1_CERTIFICATE_VERIFY then begin
  Writer.WriteUInt16(TRNLTLS13ClientHello.SIGNATURE_RSA_PKCS1_SHA256);
 end else begin
  Writer.WriteUInt16(TRNLDTLS13ClientHello.SIGNATURE_ECDSA_SECP256R1_SHA256);
 end;
 Inner:=Writer.BeginVector16;
 Writer.WriteBytes(Signature,SignatureSize);
 Writer.EndVector16(Inner);
 EmitHandshake(TRNLDTLS13Client.TYPE_CERTIFICATE_VERIFY,Body,Writer.Size,true);

 if fBehaviour=RNL_TEST_TLS13_SERVER_APPLICATION_DATA_BEFORE_FINISHED then begin
  EmitProtected(TRNLTLS13Record.CONTENT_TYPE_APPLICATION_DATA,Body,4);
  result:=true;
  exit;
 end;

 // Finished over everything including the CertificateVerify
 fTranscript.Snapshot(Hash);
 if not TRNLDTLS13KeySchedule.ComputeVerifyData(Descriptor,VerifyData,
                                                fKeySchedule.ServerHandshakeTrafficSecret,
                                                TRNLSizeUInt(fHashSize),
                                                Hash,TRNLSizeUInt(fHashSize)) then begin
  exit;
 end;
 if fBehaviour=RNL_TEST_TLS13_SERVER_WRONG_VERIFY_DATA then begin
  VerifyData[0]:=VerifyData[0] xor 1;
 end;
 EmitHandshake(TRNLDTLS13Client.TYPE_FINISHED,VerifyData,fHashSize,true);

 // The application secrets come from the transcript through this Finished; the server writes with
 // its own straight away, and reads the client's only after the client's Finished
 fTranscript.Snapshot(Hash);
 result:=fKeySchedule.DeriveMasterSecret and
         fKeySchedule.DeriveApplicationTrafficSecrets(Hash,fHashSize) and
         fWriteAEAD.Initialize(fCipherSuite,fKeySchedule.ServerApplicationTrafficSecret,fHashSize);

end;

procedure TRNLTestTLS13Server.HandleClientHello(const aMessage;const aMessageSize:TRNLSizeInt);
var Reader,Extensions,Inner,List:TRNLTLSReader;
    Data:PRNLUInt8Array;
    Size,Index:TRNLSizeInt;
    ExtensionType,Group,Version:TRNLUInt16;
    Share:array[0..TRNLP256.PointSize-1] of TRNLUInt8;
    ShareSize:TRNLSizeInt;
    OffersTLS13:boolean;
    Alert:array[0..1] of TRNLUInt8;
    Descriptor:TRNLHashDescriptor;
begin

 inc(fCountClientHellos);
 ShareSize:=0;
 OffersTLS13:=false;
 fClientHelloHadCookie:=false;
 fClientOfferedProtocol:=false;

 Reader.Initialize(PRNLUInt8Array(@aMessage)^[4],aMessageSize-4);
 if not (Reader.ReadUInt16(Version) and Reader.ReadBytes(Data,32) and Reader.ReadVector8(Data,Size)) then begin
  fSawFailure:=true;
  exit;
 end;
 if Size>32 then begin
  fSawFailure:=true;
  exit;
 end;
 Move(Data^[0],fSessionID,Size);
 fSessionIDSize:=Size;
 if not (Reader.ReadVector16(Data,Size) and Reader.ReadVector8(Data,Size) and
         Reader.ReadVector16(Data,Size) and Reader.AtEnd) then begin
  fSawFailure:=true;
  exit;
 end;
 Extensions.Initialize(Data^[0],Size);
 while not Extensions.AtEnd do begin
  if not (Extensions.ReadUInt16(ExtensionType) and Extensions.ReadVector16(Data,Size)) then begin
   fSawFailure:=true;
   exit;
  end;
  Inner.Initialize(Data^[0],Size);
  if ExtensionType=TRNLTLS13ClientHello.EXTENSION_KEY_SHARE then begin
   if Inner.ReadVector16(Data,Size) then begin
    List.Initialize(Data^[0],Size);
    while not List.AtEnd do begin
     if not (List.ReadUInt16(Group) and List.ReadVector16(Data,Size)) then begin
      break;
     end;
     if (Group=fGroup) and (Size<=SizeOf(Share)) then begin
      Move(Data^[0],Share,Size);
      ShareSize:=Size;
     end;
    end;
   end;
  end else if ExtensionType=TRNLTLS13ClientHello.EXTENSION_SUPPORTED_VERSIONS then begin
   if Inner.ReadVector8(Data,Size) then begin
    Index:=0;
    while (Index+1)<Size do begin
     if ((TRNLUInt16(Data^[Index]) shl 8) or Data^[Index+1])=TRNLTLS13ClientHello.VERSION_TLS13 then begin
      OffersTLS13:=true;
     end;
     inc(Index,2);
    end;
   end;
  end else if ExtensionType=TRNLTLS13ClientHello.EXTENSION_COOKIE then begin
   if Inner.ReadVector16(Data,Size) and (Size=length(RNL_TEST_TLS13_SERVER_COOKIE)) and
      CompareMem(@Data^[0],@RNL_TEST_TLS13_SERVER_COOKIE[1],Size) then begin
    fClientHelloHadCookie:=true;
   end;
  end else if ExtensionType=TRNLTLS13ClientHello.EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION then begin
   // The list, and whether the one protocol this stub speaks is in it
   if Inner.ReadVector16(Data,Size) then begin
    List.Initialize(Data^[0],Size);
    while (not List.AtEnd) and List.ReadVector8(Data,Size) do begin
     if (Size=length(RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED)) and
        CompareMem(@Data^[0],@RNL_TEST_TLS13_SERVER_PROTOCOL_OFFERED[1],Size) then begin
      fClientOfferedProtocol:=true;
     end;
    end;
   end;
  end;
 end;
 if (not OffersTLS13) or (ShareSize=0) then begin
  fSawFailure:=true;
  exit;
 end;

 Descriptor:=TRNLTLS13CipherSuite.Descriptor(fCipherSuite);

 if fBehaviour=RNL_TEST_TLS13_SERVER_FATAL_ALERT then begin
  Alert[0]:=2;
  Alert[1]:=40;
  EmitPlain(TRNLTLS13Record.CONTENT_TYPE_ALERT,Alert,2);
  exit;
 end;

 // The retries: once, or twice for the one which asks again
 if (fBehaviour in [RNL_TEST_TLS13_SERVER_HELLO_RETRY_WITH_COOKIE,
                    RNL_TEST_TLS13_SERVER_HELLO_RETRY_FOR_OFFERED_GROUP,
                    RNL_TEST_TLS13_SERVER_HELLO_RETRY_EMPTY,
                    RNL_TEST_TLS13_SERVER_SECOND_HELLO_RETRY]) and
    ((fCountClientHellos=1) or ((fCountClientHellos=2) and (fBehaviour=RNL_TEST_TLS13_SERVER_SECOND_HELLO_RETRY))) then begin
  if fCountClientHellos=1 then begin
   fTranscript.Initialize(Descriptor);
   fTranscript.Restart(aMessage,aMessageSize);
  end else begin
   fTranscript.Add(aMessage,aMessageSize);
  end;
  if fBehaviour=RNL_TEST_TLS13_SERVER_HELLO_RETRY_FOR_OFFERED_GROUP then begin
   // Asks for x25519, which went out already, by setting the group the retry names
   fGroup:=TRNLDTLS13ClientHello.GROUP_X25519;
   SendHelloRetryRequest(true,true);
  end else if fBehaviour=RNL_TEST_TLS13_SERVER_HELLO_RETRY_EMPTY then begin
   SendHelloRetryRequest(false,false);
  end else begin
   SendHelloRetryRequest(false,true);
  end;
  exit;
 end;

 if fCountClientHellos=1 then begin
  fTranscript.Initialize(Descriptor);
 end else if (fBehaviour=RNL_TEST_TLS13_SERVER_HELLO_RETRY_WITH_COOKIE) and not fClientHelloHadCookie then begin
  // The second ClientHello has to bring the cookie back
  fSawFailure:=true;
  exit;
 end;
 fTranscript.Add(aMessage,aMessageSize);

 if not SendServerHelloAndFlight(Share,ShareSize) then begin
  fSawFailure:=true;
 end;

end;

procedure TRNLTestTLS13Server.AfterHandshake;
const ChangeCipherSpec:array[0..0] of TRNLUInt8=(1);
var Ticket:array[0..15] of TRNLUInt8;
    Update:array[0..0] of TRNLUInt8;
    Message_:TRNLUInt8DynamicArray;
    Next:array[0..63] of TRNLUInt8;
    Nothing:TRNLUInt8;
begin
 case fBehaviour of
  RNL_TEST_TLS13_SERVER_TICKET_AND_KEY_UPDATE:begin
   // A ticket of the right shape: lifetime, age_add, nonce<1>, ticket<2>, extensions<2>
   FillChar(Ticket,SizeOf(Ticket),#0);
   Ticket[3]:=60;
   Ticket[8]:=1;
   Ticket[9]:=7;
   Ticket[10]:=0;
   Ticket[11]:=2;
   Ticket[12]:=$ab;
   Ticket[13]:=$cd;
   Ticket[14]:=0;
   Ticket[15]:=0;
   Message_:=BuildMessage(TRNLTLS13Client.TYPE_NEW_SESSION_TICKET,Ticket,SizeOf(Ticket));
   EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,Message_[0],length(Message_));
   // update_requested, then the server's own keys move on
   Update[0]:=1;
   Message_:=BuildMessage(TRNLTLS13Client.TYPE_KEY_UPDATE,Update,1);
   EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,Message_[0],length(Message_));
   Nothing:=0;
   TRNLTLS13KeySchedule.ExpandLabel(TRNLTLS13CipherSuite.Descriptor(fCipherSuite),Next,fHashSize,
                                    fKeySchedule.ServerApplicationTrafficSecret,fHashSize,
                                    'traffic upd',Nothing,0);
   Move(Next,fKeySchedule.ServerApplicationTrafficSecret,fHashSize);
   fWriteAEAD.Initialize(fCipherSuite,fKeySchedule.ServerApplicationTrafficSecret,fHashSize);
  end;
  RNL_TEST_TLS13_SERVER_CHANGE_CIPHER_SPEC_AFTER_HANDSHAKE:begin
   EmitPlain(TRNLTLS13Record.CONTENT_TYPE_CHANGE_CIPHER_SPEC,ChangeCipherSpec,1);
  end;
  RNL_TEST_TLS13_SERVER_INVALID_KEY_UPDATE:begin
   Update[0]:=2;
   Message_:=BuildMessage(TRNLTLS13Client.TYPE_KEY_UPDATE,Update,1);
   EmitProtected(TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE,Message_[0],length(Message_));
  end;
  else begin
   // Nothing after the handshake for every other behaviour
  end;
 end;
end;

procedure TRNLTestTLS13Server.HandleProtectedHandshake(const aContent;const aContentSize:TRNLSizeInt);
var Offset,BodySize:TRNLSizeInt;
    MessageType:TRNLUInt8;
    Hash,Expected,Next:array[0..63] of TRNLUInt8;
    Nothing:TRNLUInt8;
    Body:PRNLUInt8Array;
begin
 // Whole messages in one record each is what the client writes, and all this stub reads
 Offset:=0;
 while (Offset+4)<=aContentSize do begin
  MessageType:=PRNLUInt8Array(@aContent)^[Offset];
  BodySize:=(TRNLSizeInt(PRNLUInt8Array(@aContent)^[Offset+1]) shl 16) or
            (TRNLSizeInt(PRNLUInt8Array(@aContent)^[Offset+2]) shl 8) or
            TRNLSizeInt(PRNLUInt8Array(@aContent)^[Offset+3]);
  if (Offset+4+BodySize)>aContentSize then begin
   fSawFailure:=true;
   exit;
  end;
  Body:=@PRNLUInt8Array(@aContent)^[Offset+4];
  if (MessageType=TRNLDTLS13Client.TYPE_CERTIFICATE) and not fHandshakeComplete then begin
   // An empty one: the request context this stub sent, which is empty, and an empty list
   fClientSentEmptyCertificate:=(BodySize=4) and (Body^[0]=0) and (Body^[1]=0) and (Body^[2]=0) and (Body^[3]=0);
   fTranscript.Add(PRNLUInt8Array(@aContent)^[Offset],4+BodySize);
  end else if (MessageType=TRNLDTLS13Client.TYPE_FINISHED) and not fHandshakeComplete then begin
   fTranscript.Snapshot(Hash);
   if (BodySize<>fHashSize) or
      not TRNLDTLS13KeySchedule.ComputeVerifyData(TRNLTLS13CipherSuite.Descriptor(fCipherSuite),Expected,
                                                  fKeySchedule.ClientHandshakeTrafficSecret,
                                                  TRNLSizeUInt(fHashSize),Hash,TRNLSizeUInt(fHashSize)) or
      not TRNLMemory.SecureIsEqual(Expected,Body^[0],fHashSize) then begin
    fSawFailure:=true;
    exit;
   end;
   fHandshakeComplete:=true;
   fReadAEAD.Initialize(fCipherSuite,fKeySchedule.ClientApplicationTrafficSecret,fHashSize);
   AfterHandshake;
  end else if (MessageType=TRNLTLS13Client.TYPE_KEY_UPDATE) and fHandshakeComplete then begin
   // The client's answer: update_not_requested, and its keys move on
   if (BodySize<>1) or (Body^[0]<>0) then begin
    fSawFailure:=true;
    exit;
   end;
   Nothing:=0;
   TRNLTLS13KeySchedule.ExpandLabel(TRNLTLS13CipherSuite.Descriptor(fCipherSuite),Next,fHashSize,
                                    fKeySchedule.ClientApplicationTrafficSecret,fHashSize,
                                    'traffic upd',Nothing,0);
   Move(Next,fKeySchedule.ClientApplicationTrafficSecret,fHashSize);
   fReadAEAD.Initialize(fCipherSuite,fKeySchedule.ClientApplicationTrafficSecret,fHashSize);
   fClientAnsweredKeyUpdate:=true;
  end else begin
   fSawFailure:=true;
   exit;
  end;
  inc(Offset,4+BodySize);
 end;
end;

procedure TRNLTestTLS13Server.ProcessRecords;
var Offset,Size,RecordSize,ContentSize:TRNLSizeInt;
    ContentType,InnerType:TRNLUInt8;
    Content:array[0..TRNLTLS13Record.MaximumCipherTextSize-1] of TRNLUInt8;
    Received:TRNLRawByteString;
begin
 Offset:=0;
 while (fIncomingSize-Offset)>=5 do begin
  ContentType:=fIncoming[Offset];
  Size:=(TRNLSizeInt(fIncoming[Offset+3]) shl 8) or fIncoming[Offset+4];
  RecordSize:=5+Size;
  if (fIncomingSize-Offset)<RecordSize then begin
   break;
  end;
  if ContentType=TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE then begin
   // Only the ClientHello travels in the clear, and this stub expects it in one record
   if (Size>=4) and (fIncoming[Offset+5]=TRNLDTLS13Client.TYPE_CLIENT_HELLO) then begin
    HandleClientHello(fIncoming[Offset+5],Size);
   end else begin
    fSawFailure:=true;
   end;
  end else if ContentType=TRNLTLS13Record.CONTENT_TYPE_CHANGE_CIPHER_SPEC then begin
   // The client's middlebox change_cipher_spec, dropped as RFC 8446 section 5 says
  end else if ContentType=TRNLTLS13Record.CONTENT_TYPE_ALERT then begin
   // In the clear only until the client has sent its first protected record. Before that it may not
   // have keys at all - it can fail on the ServerHello itself - and afterwards an unprotected alert
   // is a client which forgot to protect it, which taking it here would hide.
   if (Size=2) and not fClientSentProtected then begin
    fAlertFromClient:=fIncoming[Offset+6];
   end else begin
    fSawFailure:=true;
   end;
  end else if fReadAEAD.Ready and
              TRNLTLS13Record.Unprotect(Content,ContentSize,InnerType,fReadAEAD,
                                        fIncoming[Offset],RecordSize) then begin
   fClientSentProtected:=true;
   case InnerType of
    TRNLTLS13Record.CONTENT_TYPE_HANDSHAKE:begin
     HandleProtectedHandshake(Content,ContentSize);
    end;
    TRNLTLS13Record.CONTENT_TYPE_ALERT:begin
     if ContentSize=2 then begin
      fAlertFromClient:=Content[1];
      if Content[1]=0 then begin
       fClientClosed:=true;
      end;
     end;
    end;
    TRNLTLS13Record.CONTENT_TYPE_APPLICATION_DATA:begin
     SetLength(Received,ContentSize);
     if ContentSize>0 then begin
      Move(Content,Received[1],ContentSize);
     end;
     fReceived:=fReceived+Received;
    end;
    else begin
     fSawFailure:=true;
    end;
   end;
  end else begin
   fSawFailure:=true;
  end;
  inc(Offset,RecordSize);
 end;
 if Offset>0 then begin
  if Offset<fIncomingSize then begin
   Move(fIncoming[Offset],fIncoming[0],fIncomingSize-Offset);
  end;
  dec(fIncomingSize,Offset);
 end;
end;

procedure TRNLTestTLS13Server.ProcessIncoming(const aData;const aDataSize:TRNLSizeInt);
begin
 Append(fIncoming,fIncomingSize,aData,aDataSize);
 ProcessRecords;
end;

function TRNLTestTLS13Server.PopOutgoing(out aData;const aMaximumDataSize:TRNLSizeInt):TRNLSizeInt;
begin
 result:=fOutgoingSize;
 if result>aMaximumDataSize then begin
  result:=aMaximumDataSize;
 end;
 if result>0 then begin
  Move(fOutgoing[0],aData,result);
  if result<fOutgoingSize then begin
   Move(fOutgoing[result],fOutgoing[0],fOutgoingSize-result);
  end;
  dec(fOutgoingSize,result);
 end else begin
  result:=0;
 end;
end;

function TRNLTestTLS13Server.OutgoingSize:TRNLSizeInt;
begin
 result:=fOutgoingSize;
end;

function TRNLTestTLS13Server.Send(const aData:TRNLRawByteString):boolean;
begin
 result:=fHandshakeComplete and fWriteAEAD.Ready;
 if result and (length(aData)>0) then begin
  EmitProtected(TRNLTLS13Record.CONTENT_TYPE_APPLICATION_DATA,aData[1],length(aData));
 end;
end;

procedure TRNLTestTLS13Server.SendCloseNotify;
var Alert:array[0..1] of TRNLUInt8;
begin
 Alert[0]:=1;
 Alert[1]:=0;
 EmitProtected(TRNLTLS13Record.CONTENT_TYPE_ALERT,Alert,2);
end;

function TRNLTestTLS13Server.TakeReceived:TRNLRawByteString;
begin
 result:=fReceived;
 fReceived:='';
end;

end.
