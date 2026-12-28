// Optional browser regression. Runs in a new offline context on our file only.
// Resolve the developer's installed Playwright package, no browser downloads.
import {createRequire} from "node:module";
import assert from "node:assert/strict";
const {chromium}=createRequire(import.meta.url)("playwright");
const browser=await chromium.launch({channel:"chrome",headless:true});
try{
  const ctx=await browser.newContext({offline:true,viewport:{width:1280,height:720},locale:"de-DE",timezoneId:"Europe/Berlin"});
  const page=await ctx.newPage();
  page.setDefaultTimeout(3800);
  const problems=[];
  page.on("pageerror",e=>problems.push(e.message));
  page.on("request",r=>{if(!r.url().startsWith("file:"))problems.push("external request")});
  let confirm=true;
  page.on("dialog",dialog=>confirm?dialog.accept():dialog.dismiss());
  await page.goto(new URL("../docs/Referee.html",import.meta.url).href);
  const byId=id=>page.locator("#"+id);
  const text=id=>byId(id).textContent();
  const set=(id,s)=>byId(id).fill(s);
  const click=id=>byId(id).click();
  const paste=async values=>{for(const [id,v]of Object.entries(values))await set(id,v)};
  const sizes=async section=>{
    for(const width of [320,360,720,960,1280]){
      await page.setViewportSize({width,height:720});
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),section+" overflow at "+width);
    }
  };
  assert.match(await page.locator(".intro").innerText(),/No PC scan.*Self-test/s);
  const tab=async id=>{
    assert.ok(await byId(id).isVisible());
    assert.equal(await page.locator("[role=tabpanel]:visible").count(),1);
    assert.equal(await page.locator("[role=tab][aria-selected=true]").getAttribute("aria-controls"),id);
  };
  await tab("session");
  await sizes("Session");
  await byId("sessionTab").focus();
  for(const [key,id] of [["ArrowRight","footage"],["End","assess"],["ArrowRight","session"],["ArrowLeft","assess"],["Home","session"]]){
    await page.keyboard.press(key);
    await tab(id);
    assert.ok(await page.locator("[role=tab][aria-selected=true]:focus").count());
  }
  await page.locator("#schedule summary").click();
  await set("due0","2005-04-18 10:30");
  assert.match(await text("deadlineCount"),/1 overdue/);
  await click("done0");
  assert.match(await text("deadlineCount"),/None pending/);
  await set("due1","invalid time");
  assert.match(await text("deadlineCount"),/Check dates/);
  await set("due1","");
  await page.locator("#schedule summary").click();
  await click("generate");
  const first=await text("code");
  assert.match(first,/^[A-HJ-NP-Z2-9]{6}$/);
  await paste({liveId:"0123-bcde-9876",copyId:"0123BCDE9877"});
  assert.match(await text("pair"),/Different IDs/);
  await set("copyId","0123BCDE9876");
  assert.match(await text("pair"),/IDs match/);
  await page.locator("#pairDesk summary").click();
  await paste({secondLive:"0123BCDE9876",secondCopy:"0123BCDE9876"});
  assert.match(await text("pairHint"),/same report ID/);
  confirm=false;
  await click("generate");
  assert.equal(await text("code"),first);
  assert.equal(await byId("secondLive").inputValue(),"0123BCDE9876");
  confirm=true;
  await click("generate");
  assert.equal(await byId("secondLive").inputValue(),"");
  assert.notEqual(await text("code"),first);
  assert.equal(await byId("liveId").inputValue(),"");
  await page.getByText("Convert local time to UTC",{exact:true}).click();
  await paste({liveId:"abcd-1234-5678",local:"2026-01-22 23:59",zone:"-05:00",scope:"WZ-02 Match",appeal:"Organizer"});
  assert.match(await text("utcHint"),/2026-01-23 04:59:00 UTC/);
  const current=t=>new Date(Date.now()-t*60000).toISOString().slice(0,19).replace("T"," ");
  await paste({start:current(40),end:current(10)});
  assert.match(await text("windowHint"),/30\.0 min/);
  await click("continue");
  await tab("footage");
  for (const kind of ["panels","activity","input","pov","second"]){
    await byId("focus").selectOption(kind);
    assert.ok((await text("questions")).length>200);
  }
  await byId("role").selectOption({index:2});
  await byId("protection").selectOption({index:3});
  await set("route","Capture only <i>test</i>");
  await sizes("Footage");
  await click("sessionTab");
  await paste({copyId:"ABCD12345678",secondLive:"ffff00001111",secondCopy:"FFFF00001112",primaryAt:"2026-12-21 23:55:00",secondaryAt:"2026-12-22 00:10:00"});
  assert.match(await text("pairHint"),/differs from its live/);
  await set("secondCopy","FFFF00001111");
  assert.match(await text("pairHint"),/900 seconds.*Both ID pairs agree/);
  await set("secondaryAt","2026-12-22 00:10:01");
  assert.match(await text("pairHint"),/over 15 minutes/);
  await set("secondaryAt","2026-12-22 00:03");
  assert.match(await text("pairHint"),/full time with seconds/);
  await set("secondaryAt","2026-12-22 00:03:00");
  await sizes("Pair");
  await click("footageTab");
  assert.equal(await byId("route").inputValue(),"Capture only <i>test</i>");
  const mark=async(fields)=>{
    await paste(fields);
    await page.locator("#bookmark button").click();
  };
  await mark({clip:"A",stamp:"01:30",offset:"-90",uncertain:"2",fact:"Earlier teammate ping"});
  await mark({clip:"B",origin:"A",stamp:"00:00",offset:"0",fact:"<b>Copy</b>"});
  assert.match(await text("counts"),/2 bookmarks.*1 source group/);
  assert.match(await text("timeline"),/Boundary uncertain/);
  assert.equal(await byId("timeline").locator("b").count(),0);
  await set("clip","DRAFT");
  await click("continue");
  await tab("assess");
  assert.equal(await byId("recap").locator("li").count(),2);
  assert.equal(await byId("recap").locator("b").count(),0);
  await sizes("Reviews");
  for(const id of ["Ref-1","Ref-2"]){
    await paste({name:id,observation:"Visible "+id,alternative:"Ping before the peek"});
    await byId("view").selectOption({index:1});
    if(id==="Ref-1"){
      await click("seal");
      assert.match(await text("reviewError"),/Open Footage/);
      await click("footageTab");
      await set("clip","");
      await click("reviewsTab");
      assert.equal(await byId("observation").inputValue(),"Visible Ref-1");
    }
    await click("seal");
    if(id==="Ref-1"){
      assert.ok(await byId("review").isHidden());
      for(const id of ["role","focus","secondLive","copyId"]) assert.ok(await byId(id).isDisabled());
      assert.ok(!(await page.locator("body").innerText()).includes("Visible Ref-1"));
      await page.evaluate(()=>window.dispatchEvent(new Event("beforeprint")));
      assert.ok(!(await text("paper")).includes("Visible Ref-1"));
      await page.evaluate(()=>window.dispatchEvent(new Event("afterprint")));
      await click("sessionTab");
      assert.ok(await byId("generate").isDisabled());
      await click("reviewsTab");
      await click("next");
    }
  }
  await click("compare");
  assert.match(await text("reviews"),/Visible Ref-2/);
  await page.evaluate(()=>window.dispatchEvent(new Event("beforeprint")));
  for(const s of ["ABCD-1234-5678","WZ-02 Match","Organizer","Earlier teammate ping","Visible Ref-1","FFFF-0000-1111","480 seconds","Capture only <i>test</i>","Streaming or capture"])assert.ok((await text("paper")).includes(s));
  assert.equal(await byId("paper").locator("i").count(),0);
  await page.evaluate(()=>window.dispatchEvent(new Event("afterprint")));
  assert.equal(await text("paper"),"");
  await Promise.all([page.waitForEvent("load"),click("reset")]);
  await tab("session");
  assert.match(await text("reviewCount"),/0 of 2/);
  for(const id of ["scope","liveId","secondLive","route","due0"])assert.equal(await byId(id).inputValue(),"");
  assert.deepEqual(problems,[]);
  console.log("PASS. Offline referee desk, 5 widths, keyboard tabs, deadlines, fresh codes, IDs, UTC, second PC timing, optional inputs, five concern guides, duplicate sources, text escaping, independent notes, print view and reset.");
}finally{await browser.close()}
