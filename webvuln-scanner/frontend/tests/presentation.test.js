import test from 'node:test'
import assert from 'node:assert/strict'
import {errorMessage,formatDate,redact,filterFindings} from '../src/services/presentation.js'
test('backend errors are preserved',()=>assert.equal(errorMessage({response:{data:{detail:'Target not authorised'}}}),'Target not authorised'))
test('structured validation errors become readable text',()=>assert.equal(errorMessage({response:{data:{detail:[{loc:['body','modules'],msg:'Choose a check'}]}}}),'modules: Choose a check'))
test('network failures explain recovery',()=>assert.match(errorMessage({code:'ERR_NETWORK'}),/backend is running/))
test('severity and type filters combine',()=>{const rows=[{severity:'High',type:'XSS'},{severity:'Low',type:'XSS'},{severity:'High',type:'SQL'}];assert.equal(filterFindings(rows,'High','XSS').length,1);assert.equal(filterFindings(rows,'All','All').length,3)})
test('known secret query values are redacted',()=>assert.equal(redact('http://localhost/?access_token=secret&x=1'),'http://localhost/?access_token=[redacted]&x=1'))
test('authorization bearer values are hidden',()=>assert.equal(redact('Authorization: Bearer topsecret'),'Authorization: [redacted]'))
test('timezone-less backend timestamps are treated as UTC',()=>assert.equal(formatDate('2026-09-21T10:00:00'),formatDate('2026-09-21T10:00:00Z')))
test('pending timestamps are explicit',()=>assert.equal(formatDate(null),'Not started'))
