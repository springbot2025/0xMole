"""Offline 21-scene Docker contract and concurrent model gateway regression."""
import argparse,io,json,re,subprocess,tarfile,tempfile,uuid
from pathlib import Path

server_code=r"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
import json,time
guard=Lock()
active=0
peak=handlers=handler_peak=0
phase_limits=set()
class Gateway(BaseHTTPRequestHandler):
    def log_message(self,*_): pass
    def do_POST(self):
        global active,peak,handlers,handler_peak
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if DENY_PAYMENT:
            print("payment_rejection",flush=True)
            self.send_response(402)
            self.send_header("Content-Length","0")
            self.end_headers()
            return
        assert body["model"]=="deepseek-v4.1-flash"
        packet=json.loads(body["messages"][-1]["content"])
        phase=packet["phase"]
        assert body["reasoning_effort"]==("medium" if phase=="final" else "low")
        events={e["id"]:e for e in packet["events"]}
        root=next((e for e in events.values() if e["kind"]=="process"),None)
        reply={"findings":[],"queries":[]}
        if root:
            if phase=="screen":
                reply["queries"]=[{"tool":"timeline","anchor":root["id"],"limit":8}]
            elif phase=="investigate":
                if len(events)<17:
                    reply["queries"]=[{"tool":"neighbors","anchor":root["id"],"limit":8}]
                else:
                    reply["queries"]=[{"tool":"timeline","anchor":root["id"],"seconds":180,"limit":8}]
            else:
                item=next((e for e in events.values() if e["kind"]=="file" and root["id"] in e["links"]),None)
                if item:
                    reply["findings"]=[{"id":item["id"],"tactic":"TA0003",
                                        "confidence":"high","support":[root["id"]]}]
        with guard:
            observed=(phase,body["reasoning_effort"],body["max_tokens"])
            if observed not in phase_limits:
                phase_limits.add(observed)
                print("phase_limit",*observed,flush=True)
            handlers+=1
            if handlers>handler_peak:
                handler_peak=handlers
                print("handlers",handlers,flush=True)
            active+=1
            if active>peak:
                peak=active
                print("peak",peak,flush=True)
        try:
            time.sleep(.075)
            wire=json.dumps({"choices":[{"finish_reason":"stop","message":{"content":json.dumps(reply)}}],
                             "usage":{"prompt_tokens":900,"completion_tokens":130}}).encode()
            self.send_response(200)
            self.send_header("Content-Length",str(len(wire)))
            self.end_headers()
            # Commit the response and close its outstanding-request interval atomically.
            # Handler teardown can outlive the response that the client has already read.
            with guard:
                try:
                    self.wfile.write(wire)
                finally:
                    active-=1
            time.sleep(TAIL_SECONDS)
        finally:
            with guard: handlers-=1
ThreadingHTTPServer(("0.0.0.0",8183),Gateway).serve_forever()
"""

def docker(*args,**kwargs):
    return subprocess.run(["docker",*args],check=True,**kwargs)

tag=uuid.uuid4().hex[:8]
network,volume,api,run=[name+"-"+tag for name in ("v8-testnet","v8-testdata","v8-testapi","v8-testrun")]
cli=argparse.ArgumentParser(description=__doc__)
cli.add_argument("image")
cli.add_argument("report", type=Path)
cli.add_argument("--tail",type=float,default=0.)
cli.add_argument("--deny-payment",action="store_true",help="Compare a 402-rejected batch with the offline runner byte for byte")
args=cli.parse_args()
image=args.image
server_code=server_code.replace("TAIL_SECONDS",str(args.tail)).replace("DENY_PAYMENT",str(args.deny_payment))
try:
    docker("network","create","--internal",network,stdout=subprocess.DEVNULL)
    docker("volume","create",volume,stdout=subprocess.DEVNULL)
    with tempfile.TemporaryFile() as blob:
        def add(tar,name,body):
            payload=body.encode()
            member=tarfile.TarInfo(name)
            member.size=len(payload)
            tar.addfile(member,io.BytesIO(payload))
        with tarfile.open(fileobj=blob,mode="w") as tar:
            for scene in range(21):
                directory=f"fixture-{scene:02d}"
                index={}
                for hostid in range(12):
                    host=f"lab-{hostid}"
                    pid=2000+hostid
                    path=f"data/{host}/ecar.json"
                    ts=1700000000000
                    images=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
                    commands=[r"powershell.exe -EncodedCommand AaBbCcDdEeFfGgHh",
                              r"powershell.exe -file C:\Users\example\plot.ps1",
                              "powershell.exe Invoke-Expression",
                              "powershell.exe whoami"]
                    common={"timestamp_ms":ts,"hostname":host,"pid":pid}
                    process={**common,"object":"PROCESS","action":"CREATE","properties":{
                        "command_line":commands[hostid%len(commands)],"image_path":images}}
                    files=[{**common,"timestamp_ms":ts+n*1000,"object":"FILE","action":"CREATE",
                            "properties":{"image_path":images,"file_path":f"C:/local/test-{n}.txt"}}
                           for n in range(1,31)]
                    content="\n".join(map(json.dumps,[process]+files))+"\n"
                    add(tar,f"{directory}/{path}",content)
                    for n in range(1,32):
                        index[f"p-{scene}-{hostid}-{n}"]={"filepath":path,"linenumber":n}
                add(tar,f"{directory}/Label_Index.json",json.dumps(index))
        blob.seek(0)
        docker("run","--rm","-i","--network","none","-v",volume+":/data",
               "--entrypoint","tar",image,"-xf","-","-C","/data",stdin=blob)
    docker("run","-d","--name",api,"--network",network,"--entrypoint","python",image,
           "-c",server_code,stdout=subprocess.DEVNULL)
    evaluated=docker("run","--name",run,"--network",network,"-v",volume+":/data:ro",
          "-e","DATA_PATH=/data","-e","ANSWER_PATH=/output",
          "-e",f"OPENAI_BASE_URL=http://{api}:8183/v1","-e","OPENAI_API_KEY=fixture-key",
          "-e",'OPENAI_MODEL=["glm-5.3","deepseek-v4.1-flash"]',image,
          capture_output=True,text=True,encoding="utf-8")
    logs=docker("logs",api,capture_output=True,text=True,encoding="utf-8").stdout
    head=next(e for e in evaluated.stderr.splitlines() if "review_summary=" in e)
    stat=json.loads(head.split("review_summary=",1)[1])
    if args.deny_payment:
        attempts=logs.count("payment_rejection")
        assert 1<=attempts<=12 and stat["disabled"] and stat["http_402"]==attempts,stat
        assert stat["valid_responses"]==0,stat
        reference=run+"-offline"
        try:
            docker("run","--name",reference,"--network","none","-v",volume+":/data:ro",
                   "-e","DATA_PATH=/data","-e","ANSWER_PATH=/output",image,capture_output=True)
            with tempfile.TemporaryDirectory() as dest:
                root=Path(dest)
                for name,directory in ((run,"rejected"),(reference,"offline")):
                    docker("cp",name+":/output",str(root/directory))
                files=sorted((root/"offline").glob("*/predict.json"))+[(root/"offline"/"done.txt")]
                assert len(files)==22 and all(path.read_bytes()==(root/"rejected"/path.relative_to(root/"offline")).read_bytes() for path in files)
        finally:
            subprocess.run(["docker","rm","-f",reference],capture_output=True)
        output={"scenes":21,"matched_files":len(files),"rejections":attempts,"transport":stat}
        args.report.write_text(json.dumps(output,indent=2),encoding="utf-8")
        print(json.dumps(output))
        raise SystemExit(0)
    peak=max(int(n) for n in re.findall(r"peak (\d+)",logs))
    assert 2<=peak<=12,peak
    assert stat["model"]=="deepseek-v4.1-flash" and stat["medium_valid_responses"]>0,stat
    assert stat["accounted_cny"]<=stat["budget_cny"]<=20 and evaluated.stderr.count("scene_review=fixture-")==21
    with tempfile.TemporaryDirectory() as dest:
        docker("cp",run+":/output/.",dest)
        assert len(list(Path(dest).glob("*/predict.json")))==21
        assert (Path(dest)/"done.txt").read_bytes()==b""
    output={"gateway_peak_parallel":peak,"scenes":21,"transport":stat,
            "scenes_with_additions":sum(bool(int(n)) for n in re.findall(r'"ids_added": (\d+)',evaluated.stderr))}
    output["phase_limits"]={phase:{"effort":mode,"output_tokens":int(limit)}
                            for phase,mode,limit in re.findall(r"phase_limit (\w+) (\w+) (\d+)",logs)}
    if stat["budget_cny"]==20:
        assert output["phase_limits"]=={
            "screen":{"effort":"low","output_tokens":3072},
            "investigate":{"effort":"low","output_tokens":6144},
            "final":{"effort":"medium","output_tokens":8192}},output["phase_limits"]
    output["handler_peak"]=max(int(n) for n in re.findall(r"handlers (\d+)",logs))
    output["handler_tail_seconds"]=args.tail
    args.report.write_text(json.dumps(output,indent=2),encoding="utf-8")
    print(json.dumps(output))
finally:
    for name in (run,api):
        subprocess.run(["docker","rm","-f",name],capture_output=True)
    for command,name in (("network",network),("volume",volume)):
        subprocess.run(["docker",command,"rm",name],capture_output=True)
