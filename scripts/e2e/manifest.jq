# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

def suite_version: "linux-amd64-v1";
def scenarios:
  [
    ["E01","TestCLIProxyCampus","Campus HTTP only through tunnel"],
    ["E02","TestCLITunnelDenied","Explicit denial, no service hit"],
    ["E03","TestCLIResumeAfterStop","Release ports and reuse session"],
    ["E04","TestCLIUntrustedGateway","Reject unknown CA"],
    ["E05","TestCLIPortConflict","Exit before login"],
    ["P01","TestCLIConnect","CONNECT with trusted origin"],
    ["P02","TestCLISocks","SOCKS IP and remote name"],
    ["P03","TestCLIPayload","Payload integrity and reuse"],
    ["P04","TestCLIUpgrade","Duplex upgrade"],
    ["A01","TestCLIOAuth","Browser login and resume"],
    ["A02","TestCLIReauthorize","Expired session and host switch"],
    ["A03","TestCLIOAuthFailure","Reject incomplete login"],
    ["L01","TestCLIStopSetup","Stop during setup"],
    ["L02","TestCLIStopTransfer","Stop during active transfer"],
    ["L03","TestCLINodeFailover","Failover and unavailable nodes"],
    ["D01","TestCLIDNSViews","Independent DNS views"],
    ["D02","TestCLIDNSFallback","Campus DNS fallback"],
    ["D03","TestCLIDNSFailure","No system DNS leak"],
    ["D04","TestCLIDNSMulti","Multiple DNS answers and cache"],
    ["T01","TestCLITunnelTransfer","UDP DNS and TCP tunnel data integrity"],
    ["T02","TestCLIUnsupportedL3","Reject unsupported L3 without direct fallback"],
    ["R01","TestCLIRouting","Correct resource routing"],
    ["R02","TestCLISharedIP","Shared IP resource selection"],
    ["R03","TestCLIDeniedFallback","No direct fallback after denial"],
    ["N01","TestNightlyRestart","100 restarts"],
    ["N02","TestNightlyConcurrent","1000 requests at concurrency 32"],
    ["N03","TestNightlyStream","60-second unthrottled stream"],
    ["N04","TestNightlyFaults","20 fault cycles"]
  ] | map({id:.[0],name:.[1],expected:.[2]});
def required: scenarios | map(select(.id | startswith("N") | not));
def desktop_cases: [{id:"S01",name:"TestCLISystemProxy",expected:"System proxy in Chrome, cleanup and recovery"}];
def gui_cases: [{id:"S03",name:"TestGUI",expected:"GUI cancel, connect, browser access, disconnect and quit"}];
