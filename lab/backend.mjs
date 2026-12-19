// Use the registered OpenClaw OpenShell backend directly, without inference.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
const {LAB}=process.env;
const load = path => import(pathToFileURL(LAB+'/node_modules/'+path));
const {default:plugin}=await load('@openclaw/openshell-sandbox/dist/index.js');
const sdk=await load('openclaw/dist/plugin-sdk/sandbox.js');
const pluginConfig={command:LAB+'/os9/bin/openshell',gateway:'clawtrim',mode:'remote',from:'clawtrim-probe:v1',autoProviders:false,providers:[],policy:LAB+'/base.yaml',timeoutSeconds:180};
const workspace=LAB+'/workspace';
fs.mkdirSync(workspace,{recursive:true});
const config={agents:{defaults:{workspace,sandbox:{mode:'all',backend:'openshell',scope:'agent',workspaceAccess:'rw'}}},plugins:{entries:{openshell:{enabled:true,config:pluginConfig}}}};
plugin.register({config,pluginConfig,registrationMode:'full',registerCli(){},lifecycle:{registerRuntimeLifecycle(){}}});
const realScope=['--agent','--bootstrap'].includes(process.argv[2]);
const scopeKey=realScope ? 'agent:clawtrim:workspace:'+createHash('sha256').update(workspace).digest('hex').slice(0,32) : 'agent:clawtrim';
const backend=await sdk.requireSandboxBackendFactory('openshell')({
  scopeKey,cfg:{workspaceAccess:'rw',docker:{env:{}}},workspaceDir:workspace,agentWorkspaceDir:workspace,agentId:'clawtrim',sessionKey:'agent:clawtrim:main'
});
if (realScope) {
  if (process.argv[2]==='--bootstrap') {
    await backend.runShellCommand({script:'id; pwd'});
    fs.writeFileSync(LAB+'/agent-name',backend.runtimeId);
  }
  console.log(backend.runtimeId);
  process.exit(0);
}
fs.writeFileSync(LAB+'/name',backend.runtimeId);
const result=await backend.runShellCommand({script:process.argv[2] || 'id; readlink -f "$(command -v python3)"; pwd',stdin:process.argv[3]?fs.readFileSync(process.argv[3]):undefined});
process.stdout.write(result.stdout);
if(result.stderr?.length)process.stderr.write(result.stderr);
