import test from 'node:test'
import assert from 'node:assert/strict'
import api from '../src/services/api.js'
import {getReport} from '../src/services/scanService.js'
globalThis.localStorage={getItem:()=> 'local-test-token'}
for(const format of ['html','pdf'])test(`${format} reports carry authentication and retrieve binary data`,async()=>{
 let observed
 api.defaults.adapter=async config=>{observed=config;return {data:new Blob(['test report']),status:200,statusText:'OK',headers:{},config}}
 const response=await getReport(7,format)
 assert.equal(observed.url,`/scans/7/report${format==='pdf'?'/pdf':''}`)
 assert.equal(observed.headers.Authorization,'Bearer local-test-token')
 assert.equal(observed.responseType,'blob')
 assert.equal(await response.data.text(),'test report')
})

test('PDF requests pass the selected theme and bypass cached reports',async()=>{
 let observed
 api.defaults.adapter=async config=>{observed=config;return {data:new Blob(['test report']),status:200,statusText:'OK',headers:{},config}}
 await getReport(7,'pdf','light')
 assert.equal(observed.params.theme,'light')
 assert.equal(typeof observed.params.fresh,'number')
 assert.equal(observed.headers['Cache-Control'],'no-cache')
})
