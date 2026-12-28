// Open the local walkthrough and the evidence lab in a fresh offline context.
import {createRequire} from "node:module";
import assert from "node:assert/strict";
const {chromium}=createRequire(import.meta.url)("playwright");
const browser=await chromium.launch({channel:"chrome",headless:true});
try {
  const ctx=await browser.newContext({offline:true,viewport:{width:1280,height:720}});
  const page=await ctx.newPage();
  const issues=[];
  page.setDefaultTimeout(4000);
  page.on("request",r=>{if(!/^(file:|data:)/.test(r.url()))issues.push("external request")});
  page.on("pageerror",e=>issues.push(e.message));
  const copies = process.argv.includes("--kit") ? ["../dist/MatchCheck-Preview.html"] : ["../docs/Walkthrough.html","../dist/MatchCheck-Preview.html"];
  for(const file of copies){
    const standalone=file.endsWith("MatchCheck-Preview.html");
    await page.goto(new URL(file, import.meta.url).href);
    assert.equal(await page.locator("script,iframe,object,embed,form").count(),0);
    assert.equal(await page.locator("input[type=radio]").count(),14);
    assert.match(await page.locator("header").textContent(),/NO PC SCAN/);
    await page.keyboard.press("Tab");
    assert.ok(await page.locator("#s0:focus-visible").count());
    await page.keyboard.press("ArrowRight");
    assert.ok(await page.locator("#p1").isVisible());
    for(const width of [375,720,1280]){
      await page.setViewportSize({width,height:720});
      for(let i=0;i<14;i++){
        const label=page.locator("label[for=s"+i+"]");
        await label.click();
        const frame=page.locator("#p"+i);
        assert.equal(await page.locator("figure:visible").count(),1);
        assert.ok(await frame.isVisible());
        assert.ok(await page.locator("#s"+i).isChecked());
        assert.ok((await frame.locator("figcaption").textContent()).length>55);
        assert.ok(await frame.locator("img").evaluate((im,bundled)=>
          im.src.startsWith(bundled ? "data:image/png;base64," : "file:") && im.naturalWidth===880 &&
          im.naturalHeight===626 && im.alt.includes("Synthetic MatchCheck"), standalone));
        assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),"Horizontal overflow at "+width);
      }
    }
  }
  console.log("PASS. Offline walkthrough, 14 synthetic screens at 3 widths, keyboard controls.");
  await page.goto(new URL("../docs/Evidence-Lab.html",import.meta.url).href);
  assert.equal(await page.locator("script,iframe,object,embed,form,link").count(),0);
  assert.equal(await page.locator("input").count(),2);
  await page.keyboard.press("Tab");
  assert.ok(await page.locator("#separate:focus-visible").count());
  await page.keyboard.press("ArrowRight");
  assert.ok(await page.locator("#disputed-result").isVisible());
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  assert.ok(await page.locator("details[open]").count());
  for(const width of [320,375,720,880,1280]){
    await page.setViewportSize({width,height:720});
    for(const [id,key,title,n] of [
      ["separate","C","Review needed","1"],
      ["disputed","B","Incomplete coverage","0"]
    ]){
      await page.locator("label[for="+id+"]").click();
      assert.ok(await page.locator("#"+id).isChecked());
      assert.equal(await page.locator(".variable .key:visible").textContent(),key);
      assert.equal(await page.locator("h3:visible").textContent(),title);
      assert.deepEqual(await page.locator("dd:visible").allTextContents(),[n,n]);
      assert.equal(await page.locator(".flow:visible").count(),1);
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),"Evidence lab overflow at "+width);
    }
  }
  assert.deepEqual(issues,[]);
  console.log("PASS. Evidence lab, both cases at 5 widths, keyboard controls and no external requests.");
} finally {
  await browser.close();
}
