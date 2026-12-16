import {chromium} from 'playwright';
import {execFileSync,spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';

process.loadEnvFile('.env');
const origin='http://localhost:8180';
const username='browser-'+randomBytes(8).toString('hex');
const env={...process.env, BANK_CONSUME_TOKEN:randomBytes(32).toString('hex'),
  BANK_PORT:'8180',SECUREAUTH_PORT:'8182',BANK_DB:':memory:',
  SERVER_PORT:'8182',SECUREAUTH_BROWSER_ORIGIN:origin,
  SPRING_DATASOURCE_URL:'jdbc:postgresql://127.0.0.1:'+(process.env.POSTGRES_PORT||15432)+'/secureauth_test?currentSchema=secureauth,public',
  SPRING_DATA_REDIS_DATABASE:'13',SPRING_SESSION_REDIS_NAMESPACE:'secureauth:browser:'+username};
const children=[];
function start(command,args,cwd) {
  const child=spawn(command,args,{env,cwd,stdio:['ignore','pipe','inherit']});
  child.stdout.on('data',buf=>{if(/ERROR|Exception|FAILED/.test(String(buf)))console.error(String(buf).slice(0,500));});
  children.push(child);
}
const sql = query=>execFileSync('docker',['compose','exec','-T','postgres','psql','-v','ON_ERROR_STOP=1','-U','secureauth','-d','secureauth_test','-Atc',query],{encoding:'utf8'}).trim();
let browser, page;
try {
  start('java',['-jar','target/secureauth-0.0.1-SNAPSHOT.jar'],'backend');
  start('node',['demo-bank/server.js'],'.');
  for(let i=0;i<80;i++){
    if(children.some(child=>child.exitCode!==null))throw Error('Test service failed to start');
    if(await fetch(origin+'/actuator/health').then(r=>r.ok).catch(()=>false))break;
    await sleep(400);
  }
  assert.equal((await (await fetch(origin+'/actuator/health')).json()).status,'UP');
  browser=await chromium.launch({channel:'chrome',headless:true});
  page=await browser.newPage({viewport:{width:1366,height:900}});
  page.setDefaultTimeout(9000);
  page.on('pageerror',e=>console.error(e.message));
  page.on('response',r=>{if(r.status()>=400)console.log(r.status(),new URL(r.url()).pathname);});
  const cdp=await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  const click=name=>page.getByRole('button',{name,exact:true}).click();
  const visible=text=>page.getByText(text,{exact:false}).first().waitFor();
  await page.goto(origin);
  await visible('Two layers of trust');
  await page.getByRole('link',{name:'Demo bank',exact:true}).click();
  await page.getByLabel('Username').fill(username);
  await click('Register with passkey');
  await visible('Passkey registered.');
  console.log('Registration verified');
  await click('Sign in with passkey');
  await visible('Welcome, '+username);
  await visible('₹50,000.00');
  console.log('Login verified');
  assert.equal(await page.evaluate(async()=> (await fetch('/api/v1/admin/users')).status),403);
  const prepare=async()=>{
    await page.getByLabel('Recipient ID').fill('rahul');
    await page.getByLabel('Amount (INR)').fill('1000.00');
    await click('Review transfer');
    await visible('Approve with passkey');
  };
  await prepare();
  await click('Approve with passkey');
  await visible('Transfer complete');
  await visible('₹49,000.00');
  const proof=await page.evaluate(async()=>{
    const {history}=await (await fetch('/bank-api/account')).json();
    const {token}=await (await fetch('/api/v1/auth/csrf')).json();
    const result=await fetch('/bank-api/transfers/'+history[0].payment.id+'/execute',{method:'POST',
      headers:{'Content-Type':'application/json','X-CSRF-TOKEN':token},body:'{}'});
    return [history[0].status,result.status,(await (await fetch('/bank-api/account')).json()).balance];
  });
  assert.deepEqual(proof,['PAID',409,4900000]);
  console.log('Fresh approval, bank consumption, debit and replay rejection verified');
  await click('New transfer');
  await prepare();
  await click('Reject transfer');
  await visible('Transfer rejected');
  await page.reload();
  await visible('₹49,000.00');
  await visible('REJECTED');
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await page.setViewportSize({width:1366,height:900});
  // Promote only this disposable, verified test account, never a development account.
  assert.equal(sql("UPDATE secureauth.users SET role='ADMIN' WHERE username='"+username+"'"),'UPDATE 1');
  await page.goto(origin+'/admin');
  await visible('Audit chain verified');
  await visible('AUTHORIZATION_CONSUMED');
  for(const type of ['USER_REGISTERED','PASSKEY_REGISTERED','AUTHENTICATION_SUCCESS','TRANSACTION_AUTHORIZED','TRANSACTION_REJECTED']){
    await page.getByRole('cell',{name:type,exact:true}).first().waitFor();
  }
  for (const tab of ['Customers','Passkeys','Transactions']){
    await click(tab);
    await page.getByRole('columnheader',{name:({Customers:'Username',Passkeys:'Reference',Transactions:'Recipient'})[tab],exact:true}).waitFor();
    await page.getByRole('cell',{name:username,exact:true}).first().waitFor();
  }
  await visible('CONSUMED');
  console.log('Admin access, audit integrity, account, passkey and transaction views verified');
  await click('Sign out');
  await visible('Sign in with passkey');
  assert.equal(await page.evaluate(async()=> (await fetch('/bank-api/account')).status),403);
  console.log('Logout verified');
} catch(error) {
  if(page)console.error((await page.locator('body').innerText()).slice(0,700));
  throw error;
} finally {
  await browser?.close();
  for(const child of children)child.kill('SIGTERM');
  sql("UPDATE secureauth.users SET role='USER',status='DISABLED' WHERE username='"+username+"'");
}
