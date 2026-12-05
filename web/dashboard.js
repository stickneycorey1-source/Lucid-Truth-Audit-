(function(){
  "use strict";
  var keyInput=document.getElementById("apiKey");
  var statusEl=document.getElementById("connectionStatus");
  var workspace=document.getElementById("workspace");
  var endpoints={
    systems:{url:"/api/v1/governance/systems?limit=50",out:"systemsOut",count:"systemCount"},
    requirements:{url:"/api/v1/governance/requirements?limit=50",out:"requirementsOut",count:"requirementCount"},
    verify:{url:"/v1/audit/verify",out:"verifyOut"}
  };
  function showStatus(message,kind){statusEl.textContent=message;statusEl.className="status "+(kind||"");}
  function pretty(value){return JSON.stringify(value,null,2);}
  function countItems(value){
    if(Array.isArray(value))return value.length;
    if(value&&typeof value==="object"){
      var keys=["items","systems","requirements","records","results"];
      for(var i=0;i<keys.length;i++){if(Array.isArray(value[keys[i]]))return value[keys[i]].length;}
      if(typeof value.total==="number")return value.total;
    }
    return "—";
  }
  async function load(name){
    var item=endpoints[name],out=document.getElementById(item.out),key=keyInput.value.trim();
    if(!key){out.textContent="Enter an API key first.";return;}
    out.textContent="Loading…";
    try{
      var response=await fetch(item.url,{method:"GET",headers:{"X-API-Key":key,"Accept":"application/json"},cache:"no-store",credentials:"omit"});
      var body=await response.json().catch(function(){return {detail:"Response was not JSON"};});
      if(!response.ok){out.textContent="HTTP "+response.status+"\n"+pretty(body);if(name==="verify"&&response.status===403)document.getElementById("chainStatus").textContent="Admin only";return;}
      out.textContent=pretty(body);
      if(item.count){document.getElementById(item.count).textContent=countItems(body);}
      if(name==="verify"){
        var valid=body.chain_valid===true;
        document.getElementById("chainStatus").textContent=valid?"VALID":(body.chain_valid===false?"INVALID":"UNKNOWN");
        document.getElementById("chainStatus").style.color=valid?"var(--green)":"var(--amber)";
      }
    }catch(error){out.textContent="Request failed: "+String(error&&error.message||error);}
  }
  document.getElementById("connectBtn").addEventListener("click",async function(){
    if(!keyInput.value.trim()){showStatus("Enter an API key to continue.","bad");return;}
    workspace.classList.remove("hidden");
    showStatus("Loading tenant-scoped records. Administrator-only verification may return 403.","good");
    await Promise.all([load("systems"),load("requirements"),load("verify")]);
    showStatus("Requests completed. Review each endpoint result and access status.","good");
  });
  document.getElementById("clearBtn").addEventListener("click",function(){
    keyInput.value="";
    workspace.classList.add("hidden");
    ["systemsOut","requirementsOut","verifyOut"].forEach(function(id){document.getElementById(id).textContent="Cleared. Connect to load records.";});
    ["systemCount","requirementCount","chainStatus"].forEach(function(id){document.getElementById(id).textContent="—";});
    showStatus("API key cleared from the page.","");
  });
  document.querySelectorAll("[data-load]").forEach(function(button){button.addEventListener("click",function(){load(button.getAttribute("data-load"));});});
})();