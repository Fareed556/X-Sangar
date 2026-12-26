from gateway.approval.gate import ApprovalGate
from gateway.approval.channel import CallbackChannel
from gateway.core.canonical import call_hash
import asyncio
key=b'fixture only'*4
async def main():
 for test in ['same','different','expired']:
  clock=[0]
  def approve(request):
   if test=='expired':clock[0]=6
   return True
  g=ApprovalGate(CallbackChannel(approve,key),key,ttl_seconds=5,clock=lambda:clock[0])
  args={'body':'Hello'}
  def execution():
   return call_hash('session','mail','send_email',args if test!='different' else {'body':'Modified'},'definition')
  outcome=await g.authorise(session_id='session',server='mail',tool='send_email',arguments=args,definition_hash='definition',reasons=('fixture',),execution_hash=execution)
  print(test,outcome.reason)
  assert outcome.reason=={"same":"approval.granted","different":"approval.hash_mismatch","expired":"approval.expired"}[test]
asyncio.run(main())
