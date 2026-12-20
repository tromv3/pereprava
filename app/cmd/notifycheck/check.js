import {configureAlerts,observeAlert,watchAlerts,available} from './src/alerts.js';
async function run(){
 const server={id:'fixture',name:'TEST '+Date.now()};
 const probe=window.go.main.Probe;
 let checks=0;
 watchAlerts(()=>checks++);
 const confirm=async expected=>{
   // Native events and binding results are delivered asynchronously.
   for(let i=0;i<5 && checks<expected;i++)await probe.Wait();
   if(checks!==expected||!available())throw Error('checks='+checks+' expected='+expected+' network='+navigator.onLine+' available='+available());
 };
 await probe.Tick(0,'start');
 if(!await window.runtime.WindowIsMinimised())throw Error('window not minimised');
 await configureAlerts(true,[server]);
 const report={ms:5,installed:true,problems:[],warnings:[],xray:false,level:'fail'};
 const failed=()=>observeAlert(server,report);
 const recover=()=>observeAlert(server,{...report,xray:true,level:'ok'});
 await failed(); await failed(); await failed();
 if(!localStorage.getItem('vps-incident.fixture'))throw Error('first notice missing, network='+navigator.onLine);
 await probe.Tick(100,'gap');
 await probe.Tick(115,'stable');
 await confirm(1);
 await recover();
 if(localStorage.getItem('vps-incident.fixture'))throw Error('first recovery missing');
 await failed();
 await probe.Tick(120,'down');
 await probe.Tick(135,'down');
 if(available())throw Error('missing offline signal');
 await failed(); await failed();
 await probe.Tick(145,'up');
 await probe.Tick(160,'stable');
 await confirm(2);
 await failed();
 if(localStorage.getItem('vps-incident.fixture'))throw Error('stale failure counted');
 await failed();
 if(!localStorage.getItem('vps-incident.fixture'))throw Error('second notice missing');
 await probe.Tick(165,'wake');
 await probe.Tick(180,'stable');
 await confirm(3);
 if(!await window.runtime.WindowIsMinimised())throw Error('missed resume');
 await recover();
 await probe.Result(server.name+' minimised pairs sent',true);
}
run().catch(e=>window.go.main.Probe.Result(String(e),false));
