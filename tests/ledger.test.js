import test from 'node:test';
import assert from 'node:assert/strict';
import { Ledger } from '../demo-bank/ledger.js';

function fixture() {
  const ledger = new Ledger(':memory:');
  const payment = {id:'ref',userId:'owner',clientId:'abc-bank',recipient:'rahul',currency:'INR',amountMinor:100000};
  const view = {payment,status:'PENDING',transactionHash:'digest'};
  ledger.account('owner');
  ledger.save('owner',payment,view);
  return {ledger,receipt:{...view,status:'CONSUMED'}};
}
test('concurrent and repeated execution debit once',async()=>{
  const {ledger,receipt}=fixture();
  let calls=0;
  const settle=()=>ledger.settle('owner','ref',async()=>{calls++;return receipt;});
  const results=await Promise.allSettled(Array.from({length:12},settle));
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
  await assert.rejects(settle);
  assert.equal(calls,1);
  assert.equal(ledger.account('owner'),4900000);
});
test('mismatched receipt, unconfirmed result and wrong owner cannot debit',async()=>{
  for(const change of [{status:'AUTHORIZED'},{transactionHash:'wrong'},{payment:{amountMinor:1}},null]){
    const {ledger,receipt}=fixture();
    await assert.rejects(ledger.settle('other','ref',async()=>receipt));
    await assert.rejects(ledger.settle('owner','ref',async()=>change && {...receipt,...change}));
    assert.equal(ledger.account('owner'),5000000);
    assert.equal(ledger.history('owner')[0].status,'REVIEW');
  }
});
