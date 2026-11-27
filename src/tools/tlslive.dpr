(******************************************************************************
 *                              RNL TLS LIVE                                  *
 ******************************************************************************
 *                                                                            *
 * TRNLHTTPClient and TRNLTLS13Client against the real internet: the servers  *
 * a client of the public web meets, and the ways a connection has to be      *
 * refused, each with the outcome it must have. PASS or FAIL per case, and an *
 * exit code of 1 if anything failed.                                         *
 *                                                                            *
 * Not part of the suite, which is hermetic. This is the part the suite       *
 * cannot be: other people's servers, chains and CDNs, as they are today.     *
 *                                                                            *
 * badssl.com, the usual home of broken certificates, speaks no TLS 1.3       *
 * at all (checked 2026-11-27 with OpenSSL), so the failures are made from    *
 * real servers instead: a name the certificate is not for, a store without   *
 * the root, a clock before and after the validity, and a server which only   *
 * knows TLS 1.2 - the one badssl.com case which still means something.       *
 *                                                                            *
 * Build:                                                                     *
 *   cd src/tools && fpc -Mdelphi -Fu.. tlslive.dpr                           *
 *                                                                            *
 * Run:                                                                       *
 *   ./tlslive                                                                *
 *                                                                            *
 ******************************************************************************)
program tlslive;
{$ifdef fpc}
 {$mode delphi}
{$endif}
{$h+}
uses {$ifdef unix}
      cthreads,
     {$endif}
     SysUtils,
     Classes,
     RNL;

const LFSFile='https://huggingface.co/hf-internal-testing/tiny-random-gpt2/resolve/main/model.safetensors';

var CountPassed,CountFailed:TRNLSizeInt;

function HexOf(const aHash:TRNLSHA256Hash):TRNLRawByteString;
const Digits:array[0..15] of AnsiChar='0123456789abcdef';
var Index:TRNLSizeInt;
begin
 SetLength(result,64);
 for Index:=0 to 31 do begin
  result[(Index*2)+1]:=Digits[aHash[Index] shr 4];
  result[(Index*2)+2]:=Digits[aHash[Index] and 15];
 end;
end;

procedure Report(const aName:string;const aPassed:boolean;const aDetail:TRNLRawByteString);
begin
 if aPassed then begin
  inc(CountPassed);
  writeln('PASS  ',aName,'  ',aDetail);
 end else begin
  inc(CountFailed);
  writeln('FAIL  ',aName,'  ',aDetail);
 end;
end;

function Describe(const aResponse:TRNLHTTPResponse):TRNLRawByteString;
begin
 result:='result '+TRNLRawByteString(IntToStr(Ord(aResponse.Result_)))+
         ', status '+TRNLRawByteString(IntToStr(aResponse.StatusCode))+
         ', redirects '+TRNLRawByteString(IntToStr(aResponse.CountRedirects))+
         ', '+TRNLRawByteString(IntToStr(aResponse.BodySize))+' bytes';
 if aResponse.Result_=RNL_HTTP_RESULT_TLS_FAILED then begin
  result:=result+', tls failure '+TRNLRawByteString(IntToStr(Ord(aResponse.TLSFailure)))+
          ', alert '+TRNLRawByteString(IntToStr(aResponse.TLSAlert))+
          ', verdict '+TRNLRawByteString(IntToStr(Ord(aResponse.CertificateVerdict)));
 end;
 if length(aResponse.Failure)>0 then begin
  result:=result+' ('+aResponse.Failure+')';
 end;
end;

// A page which has to arrive with a success or a redirect status
procedure ExpectPage(const aName:string;const aURL:TRNLRawByteString);
var Client:TRNLHTTPClient;
    Response:TRNLHTTPResponse;
    Output:TMemoryStream;
    Ok:boolean;
begin
 Client:=TRNLHTTPClient.Create;
 Output:=TMemoryStream.Create;
 try
  Ok:=Client.Get(aURL,Output,Response);
  Report(aName,Ok and (Response.StatusCode>=200) and (Response.StatusCode<400) and (Response.BodySize>0),
         Describe(Response));
 finally
  FreeAndNil(Output);
  FreeAndNil(Client);
 end;
end;

// A connection which has to be refused at the certificate, for this reason
procedure ExpectRefused(const aName:string;const aURL:TRNLRawByteString;const aClient:TRNLHTTPClient;
                        const aVerdict:TRNLX509Verdict);
var Response:TRNLHTTPResponse;
    Ok:boolean;
begin
 Ok:=aClient.Get(aURL,nil,Response);
 Report(aName,(not Ok) and (Response.Result_=RNL_HTTP_RESULT_TLS_FAILED) and
              (Response.TLSFailure=RNL_DTLS12_CLIENT_FAILURE_BAD_CERTIFICATE) and
              (Response.CertificateVerdict=aVerdict),
        Describe(Response));
end;

procedure HuggingFaceDownload;
var Client:TRNLHTTPClient;
    Response:TRNLHTTPResponse;
    Output:TMemoryStream;
    LinkedETag,LinkedSize:TRNLRawByteString;
    FileName:string;
    Part:TFileStream;
    Ok:boolean;
begin
 Client:=TRNLHTTPClient.Create;
 Output:=TMemoryStream.Create;
 try
  // What the file is: Hugging Face says so in the first response, before the redirect to its CDN
  Client.MaximumRedirects:=0;
  Ok:=Client.Request('HEAD',LFSFile,'',nil,nil,Response);
  LinkedETag:=StringReplace(Response.Header('X-Linked-ETag'),'"','',[rfReplaceAll]);
  LinkedSize:=Response.Header('X-Linked-Size');
  Report('huggingface.co, HEAD of an LFS file names its SHA-256',Ok and (length(LinkedETag)=64),
         Describe(Response)+', x-linked-etag '+LinkedETag);
  Client.MaximumRedirects:=10;
  Ok:=Client.Get(LFSFile,Output,Response);
  Report('huggingface.co, the LFS file through the redirect to its CDN has that SHA-256',
         Ok and (Response.StatusCode=200) and (Response.CountRedirects>=1) and
         (Pos(TRNLRawByteString('huggingface.co'),Response.FinalURL)=0) and
         (HexOf(Response.BodySHA256)=LinkedETag) and
         (TRNLRawByteString(IntToStr(Response.BodySize))=LinkedSize),
         Describe(Response)+', sha256 '+HexOf(Response.BodySHA256)+', final host '+
         Copy(Response.FinalURL,1,Pos(TRNLRawByteString('/'),Copy(Response.FinalURL,9,MaxInt))+7));
  // And broken off after 100000 bytes, then resumed with Range across the same redirect
  if Output.Size<100000 then begin
   Report('huggingface.co, the same file resumed from 100000 bytes has the same SHA-256',false,
          'nothing to resume from, the download above failed');
   exit;
  end;
  FileName:=IncludeTrailingPathDelimiter(GetTempDir(false))+'rnl-tlslive-'+IntToStr(GetProcessID)+'.bin';
  Part:=TFileStream.Create(FileName,fmCreate);
  try
   Part.WriteBuffer(Output.Memory^,100000);
  finally
   FreeAndNil(Part);
  end;
  try
   Ok:=Client.Download(LFSFile,FileName,Response,true);
   Report('huggingface.co, the same file resumed from 100000 bytes has the same SHA-256',
          Ok and (Response.StatusCode=206) and (HexOf(Response.BodySHA256)=LinkedETag),
          Describe(Response));
  finally
   DeleteFile(FileName);
  end;
 finally
  FreeAndNil(Output);
  FreeAndNil(Client);
 end;
end;

var Client:TRNLHTTPClient;
    Store:TRNLX509TrustStore;
    Response:TRNLHTTPResponse;
    Ok:boolean;
begin

 CountPassed:=0;
 CountFailed:=0;

 ExpectPage('huggingface.co, RSA chain to Amazon Root CA 1','https://huggingface.co/api/models/openai-community/gpt2');
 HuggingFaceDownload;
 ExpectPage('letsencrypt.org','https://letsencrypt.org/');
 ExpectPage('www.google.com','https://www.google.com/');
 ExpectPage('www.cloudflare.com','https://www.cloudflare.com/');
 ExpectPage('github.com','https://github.com/');
 ExpectPage('www.microsoft.com, which picks AES-256-GCM','https://www.microsoft.com/');

 // A name Google's certificate is not for, sent to Google: it answers with its default certificate
 Client:=TRNLHTTPClient.Create;
 try
  Client.MapHost('wrong.rnl.invalid','www.google.com');
  ExpectRefused('a certificate for another name is refused','https://wrong.rnl.invalid/',Client,
                RNL_X509_VERDICT_WRONG_HOST_NAME);
 finally
  FreeAndNil(Client);
 end;

 Client:=TRNLHTTPClient.Create;
 Store:=TRNLX509TrustStore.Create;
 try
  Client.UseTrustStore(Store);
  ExpectRefused('a chain without its root in the store is refused','https://huggingface.co/',Client,
                RNL_X509_VERDICT_UNTRUSTED_ROOT);
 finally
  FreeAndNil(Client);
  FreeAndNil(Store);
 end;

 Client:=TRNLHTTPClient.Create;
 try
  Client.Clock:=4102444800; // 2100-01-01
  ExpectRefused('a certificate checked against 2100 has expired','https://huggingface.co/',Client,
                RNL_X509_VERDICT_EXPIRED);
  Client.CloseIdleConnection;
  Client.Clock:=946684800; // 2000-01-01
  ExpectRefused('and against 2000 it is not yet valid','https://huggingface.co/',Client,
                RNL_X509_VERDICT_NOT_YET_VALID);
 finally
  FreeAndNil(Client);
 end;

 // A server which only speaks TLS 1.2 has to be refused, whichever way it says no
 Client:=TRNLHTTPClient.Create;
 try
  Ok:=Client.Get('https://tls-v1-2.badssl.com:1012/',nil,Response);
  Report('a server which only speaks TLS 1.2 is refused',
         (not Ok) and (Response.Result_=RNL_HTTP_RESULT_TLS_FAILED) and
         ((Response.TLSFailure=RNL_DTLS12_CLIENT_FAILURE_ALERT) or
          (Response.TLSFailure=RNL_DTLS12_CLIENT_FAILURE_UNSUPPORTED_VERSION)),
         Describe(Response));
 finally
  FreeAndNil(Client);
 end;

 writeln;
 writeln(CountPassed,' passed, ',CountFailed,' failed');
 if CountFailed>0 then begin
  ExitCode:=1;
 end;

end.
