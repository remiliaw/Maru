// Optional integration test. No browser package or real browser profile required.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { once } from "node:events";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";

const url = readFileSync(0, "utf8");
const profile = process.env.MARU_TEST_PROFILE;
assert(profile && url.startsWith("http://127.0.0.1:"));
const chrome = spawn(process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe", [
    "--headless=new", "--no-first-run", "--disable-background-networking", "--disable-sync",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
    "--remote-debugging-port=0", "--user-data-dir=" + profile, "about:blank"
], { windowsHide:true, stdio:"ignore" });
const exited = once(chrome, "exit");
async function until(check, label) {
    for (let i = 0; i < 100; i++) {
        if (await check()) return;
        await delay(60);
    }
    throw Error(label);
}
let ws;
try {
    let port;
    await until(() => {
        try { port = Number(readFileSync(join(profile,"DevToolsActivePort"),"utf8").split("\n")[0]); }
        catch { return false; }
        return port;
    }, "Chrome startup");
    const pages = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
    const info = await (await fetch("http://127.0.0.1:" + port + "/json/version")).json();
    ws = new WebSocket(info.webSocketDebuggerUrl);
    await once(ws,"open");
    let sequence = 0;
    const pending = new Map(), paths = [];
    ws.onmessage = ({data}) => {
        const message = JSON.parse(data);
        if (message.method === "Network.requestWillBeSent") {
            const address = new URL(message.params.request.url);
            if (address.protocol.startsWith("http")) paths.push(address.pathname);
        }
        if (pending.has(message.id)) {
            pending.get(message.id)(message);
            pending.delete(message.id);
        }
    };
    let pageSession;
    const send = (method, params={}, sessionId = /^(Target|Browser)/.test(method) ? undefined : pageSession) => new Promise((resolve,reject) => {
        const id = ++sequence;
        pending.set(id, reply => reply.error ? reject(Error(method + ": " + reply.error.message)) : resolve(reply.result));
        ws.send(JSON.stringify({id,method,params,sessionId}));
    });
    pageSession = (await send("Target.attachToTarget",{targetId:pages.find(p=>p.type==="page").id,flatten:true})).sessionId;
    const evaluate = async expression => (await send("Runtime.evaluate",{expression,returnByValue:true})).result.value;
    // An opaque sandbox can be a separate renderer process. Inspect the
    // frame's actual DOM via its own target, never the parent's srcdoc string.
    const snapshot = async () => {
        const root = (await send("DOM.getDocument",{depth:-1,pierce:true})).root;
        const find = n => n.nodeName === "IFRAME" ? n : n.children?.map(find).find(Boolean);
        const frame = find(root);
        if (!frame) return "";
        if (frame.contentDocument) return JSON.stringify(frame.contentDocument);
        const target = (await send("Target.getTargets")).targetInfos.find(t=>t.type==="iframe" && t.url==="about:srcdoc");
        if (!target) return "";
        const {sessionId} = await send("Target.attachToTarget",{targetId:target.targetId,flatten:true});
        try {
            return JSON.stringify((await send("DOM.getDocument",{depth:-1},sessionId)).root);
        } finally {
            await send("Target.detachFromTarget",{sessionId});
        }
    };
    const text = async () => {
        // replaceChildren can detach the old target between discovery and attachment.
        for (let attempt = 0; ; attempt++) {
            try { return await snapshot(); }
            catch (error) {
                if (attempt >= 3 || !/target|session|detached/i.test(error.message)) throw error;
                await delay(80);
            }
        }
    };
    const click = async id => {
        await delay(150);
        const [x,y] = await evaluate('(()=>{const b=document.getElementById("' + id + '").getBoundingClientRect();return [b.x+b.width/2,b.y+b.height/2]})()');
        for (const type of ["mousePressed","mouseReleased"])
            await send("Input.dispatchMouseEvent",{type,x,y,button:"left",clickCount:1});
    };
    const confirm = async id => { await click(id); await click("accept"); await delay(200); };
    const ready = () => until(() => evaluate('!!document.querySelector("iframe") && !document.getElementById("images").disabled'),"preview ready");
    const running = () => until(async () => (await text()).includes("FetchDenied"),"worker ran with blocked fetch");
    await send("Network.enable");
    await send("Page.navigate",{url});
    await ready();
    assert.equal(await evaluate('document.querySelector("iframe").contentDocument'),null);
    assert.equal(await evaluate('document.querySelector("iframe").getAttribute("sandbox")'),"");
    await click("enable-all");
    await click("cancel");
    assert(await evaluate('!document.getElementById("confirmation").open'));
    assert(!paths.includes("/images") && !paths.includes("/scripts"));
    assert((await text()).includes("Invoice") && !(await text()).includes("WorkerOK"));
    await confirm("scripts");
    await running();
    assert((await text()).includes("ImportDenied"));
    assert(!paths.includes("/images"));
    assert.equal(await evaluate('document.querySelector("iframe").getAttribute("sandbox")'),"allow-scripts");
    await evaluate('window.oldFrame=document.querySelector("iframe")');
    await click("scripts");
    assert(await evaluate('!oldFrame.isConnected && oldFrame.contentWindow === null'));
    await confirm("images");
    await until(() => evaluate('document.getElementById("status").textContent.includes("4/4")'),"image only");
    await until(async () => (await text()).includes("data:image/png"),"offline pixels rendered");
    assert(!(await text()).includes("WorkerOK"));
    await click("images");
    await confirm("enable-all");
    await running();
    assert((await text()).includes("data:image/png"));
    assert.equal(paths.filter(p => p === "/images").length,1);
    await send("Page.reload");
    await until(() => paths.filter(p => p === "/read").length === 2,"fresh read");
    await ready();
    await until(async () => (await text()).includes("Invoice"),"reloaded body");
    assert(!(await text()).includes("WorkerOK") && !(await text()).includes("data:image/png"));
    assert(paths.every(p => ["/","/read","/scripts","/images","/favicon.ico"].includes(p)));
    console.log("Chrome preview checks passed");
    await send("Browser.close");
} finally {
    ws?.close();
    if (chrome.exitCode === null && !await Promise.race([exited, delay(1000)])) chrome.kill();
    await exited;
}
