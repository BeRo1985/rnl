(******************************************************************************
 *                              RNL TEST RUNNER                               *
 ******************************************************************************
 *                        Version 2026-07-27-00-00-0000                       *
 ******************************************************************************
 *                                                                            *
 * Exits with code 0 when everything passed, with 1 on a test failure and with  *
 * 2 when the watchdog had to kill a hanging test.                             *
 *                                                                            *
 * Build with FreePascal:                                                      *
 *   cd src/tests && ./build.sh && ./RNLTests                                  *
 *                                                                            *
 ******************************************************************************)
program RNLTests;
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
     Classes,
     RNL in '../RNL.pas',
     RNLSerialization in '../RNLSerialization.pas',
     RNLTestTransport in 'RNLTestTransport.pas',
     RNLTestFramework in 'RNLTestFramework.pas',
     RNLTestNetworkFaultInjector in 'RNLTestNetworkFaultInjector.pas',
     RNLTestHostPair in 'RNLTestHostPair.pas',
     RNLTestCertificates in 'RNLTestCertificates.pas',
     RNLTestAESGCMVectors in 'RNLTestAESGCMVectors.pas',
     RNLTestRSAVectors in 'RNLTestRSAVectors.pas',
     RNLTestRealChains in 'RNLTestRealChains.pas',
     RNLTestSTUNServer in 'RNLTestSTUNServer.pas',
     RNLTestDTLSServer in 'RNLTestDTLSServer.pas',
     RNLTestTLSServer in 'RNLTestTLSServer.pas',
     RNLTestHTTPServer in 'RNLTestHTTPServer.pas',
     RNLTestNATNetwork in 'RNLTestNATNetwork.pas',
     RNLTestTURNServer in 'RNLTestTURNServer.pas',
     RNLTestNetworkBottleneck in 'RNLTestNetworkBottleneck.pas',
     RNLTestRegressions in 'RNLTestRegressions.pas';

begin

 writeln('RNL ',RNL_VERSION);
 writeln('============================================================');
 writeln;

 try

  RunRegressionTests;

 except
  on e:Exception do begin
   writeln;
   writeln('!!! Unhandled ',e.ClassName,': ',e.Message);
   Flush(Output);
   Halt(1);
  end;
 end;

 if TestSummaryAndSucceeded then begin
  Halt(0);
 end else begin
  Halt(1);
 end;

end.
