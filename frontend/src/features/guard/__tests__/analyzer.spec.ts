import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import en from '@/i18n/locales/en/admin/guard'
import Select from '@/components/common/Select.vue'
import Panel from '../components/AnalyzerPanel.vue'
import type { AnalyzerConfig, RuleCandidate } from '../analyzerTypes'
const api = vi.hoisted(() => ({get: vi.fn(), save: vi.fn(), test: vi.fn(), run: vi.fn(), jobs: vi.fn(), candidates: vi.fn()}))
const governance = vi.hoisted(() => ({applyGovernanceAction: vi.fn()}))
vi.mock('../analyzerApi', () => ({analyzerAPI: api}))
vi.mock('../api', () => ({guardAPI: governance}))
const config: AnalyzerConfig = {enabled:true,base_url:'https://external.example.com/v1',model:'analyst',has_api_key:true,api_key_masked:'****1234',schedule_interval_hours:24,min_events_threshold:3,lookback_hours:48,daily_run_limit:4,max_input_samples:40,max_candidates_per_run:5,timeout_seconds:60,version:2,updated_at:'2026-12-14',updated_by:'admin'}
const candidate: RuleCandidate = {candidate_id:'c1',job_id:'j1',platform:'antigravity',rule_json:{rule_id:'ai_narrow',name:'Narrow rule',category:'cyber',mode:'observe',builtin:false,match_type:'regex',pattern:'zephyrcrypt stealthorbit',action_keywords:[],target_keywords:[],max_distance:0,description:''},rationale:'Confirmed narrow source',source_event_ids:['e1'],sample_excerpts:['redacted source'],validation_report:{compile_errors:[],benign_collisions:[],benign_corpus_count:242,source_recall:1,historical_hits:2,rejection_reasons:[]},can_block:true,status:'pending',version:1,policy_version_applied:0,reviewed_by:'',review_reason:'',reviewed_at:null,created_at:'2026-12-14'}
let wrapper: VueWrapper | undefined
beforeEach(() => {
 vi.resetAllMocks()
 api.get.mockResolvedValue({config:{...config},jobs:[]});api.candidates.mockResolvedValue({items:[structuredClone(candidate)]});api.jobs.mockResolvedValue({items:[]});api.save.mockResolvedValue({...config,version:3});api.test.mockResolvedValue({connected:true,latency_ms:12,error_message:''});api.run.mockResolvedValue({status:'succeeded'})
 governance.applyGovernanceAction.mockResolvedValue({candidate_id:'c1',status:'approved_observe',version:2,policy_version:4})
})
afterEach(() => {wrapper?.unmount();document.body.innerHTML='';vi.useRealTimers();vi.restoreAllMocks()})
async function render() {wrapper=mount(Panel,{attachTo:document.body,global:{plugins:[createI18n({legacy:false,locale:'en',messages:{en:{admin:en}}})]}});await flushPromises();return wrapper}
describe('isolated Guard analysis and approval', () => {
 it('keeps saved credentials masked, tests unsaved config and requires a reason for CAS save', async () => {
 const w=await render();const key=w.get('[data-test=analyzer-key]');expect(key.attributes('type')).toBe('password');expect((key.element as HTMLInputElement).value).toBe('');expect(key.attributes('placeholder')).toBe('****1234')
 expect(w.get('[data-test=save-analyzer]').attributes('disabled')).toBeDefined()
 await w.get('[data-test=analyzer-url]').setValue('https://different.example.com/v1');await key.setValue('dedicated-key-new');await w.get('[data-test=test-analyzer]').trigger('click');await flushPromises();expect(api.test).toHaveBeenCalledWith(expect.objectContaining({base_url:'https://different.example.com/v1',api_key:'dedicated-key-new',expected_version:2}));expect(api.save).not.toHaveBeenCalled()
 await w.get('[data-test=analyzer-reason]').setValue('review endpoint change');await w.get('form').trigger('submit');await flushPromises();expect(api.save).toHaveBeenCalledWith(expect.objectContaining({expected_version:2,reason:'review endpoint change'}));expect((w.get('[data-test=analyzer-key]').element as HTMLInputElement).value).toBe('')
 })
 it('disables blocking for benign collisions while retaining observation and explicit reason confirmation', async () => {
 api.candidates.mockResolvedValue({items:[{...candidate,can_block:false,validation_report:{...candidate.validation_report,benign_collisions:['benign collision']}}]})
 const w=await render();expect(w.get('[data-test=approve-block]').attributes('disabled')).toBeDefined();await w.get('[data-test=approve-observe]').trigger('click');await flushPromises();expect(governance.applyGovernanceAction).not.toHaveBeenCalled()
 const input=document.body.querySelector('textarea')!;input.value='review as observation';input.dispatchEvent(new Event('input',{bubbles:true}));await flushPromises();document.body.querySelector<HTMLFormElement>('[role=dialog] form')!.dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}));await flushPromises()
 expect(governance.applyGovernanceAction).toHaveBeenCalledWith('candidate_observe','c1',{reason:'review as observation',expected_version:1});expect(w.emitted('approved')).toHaveLength(1)
 })
 it('runs only through the saved configuration and refreshes the approval queue',async()=>{const w=await render();await w.get('[data-test=run-analyzer]').trigger('click');await flushPromises();expect(api.run).toHaveBeenCalledWith('');expect(api.candidates.mock.calls.length).toBeGreaterThan(1)})
 it('requires reload on a config CAS conflict and never repeats the stale save',async()=>{api.save.mockRejectedValue({status:409});const w=await render();await w.get('[data-test=analyzer-reason]').setValue('review latest version');await w.get('form').trigger('submit');await flushPromises();expect(w.get('[data-test=save-analyzer]').attributes('disabled')).toBeDefined();expect(w.text()).toContain('Settings changed elsewhere');await w.get('[data-test=reload-analyzer]').trigger('click');await flushPromises();expect(api.get).toHaveBeenCalledTimes(2)})
 it('refreshes queues silently without clearing an edited external configuration',async()=>{vi.useFakeTimers();const w=await render();await w.get('[data-test=analyzer-model]').setValue('unsaved-model');await vi.advanceTimersByTimeAsync(15000);await flushPromises();expect((w.get('[data-test=analyzer-model]').element as HTMLInputElement).value).toBe('unsaved-model');expect(api.get).toHaveBeenCalledTimes(1);expect(api.candidates).toHaveBeenCalledTimes(2)})
})

it('pauses periodic refresh while the document is hidden or the policy tab is inactive', async () => {
 vi.useFakeTimers()
 const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(false)
 const w = await render()
 await w.setProps({active:false})
 await vi.advanceTimersByTimeAsync(15000);await flushPromises()
 expect(api.candidates).toHaveBeenCalledTimes(1)
 await w.setProps({active:true});hidden.mockReturnValue(true)
 await vi.advanceTimersByTimeAsync(15000);await flushPromises()
 expect(api.candidates).toHaveBeenCalledTimes(1)
 hidden.mockReturnValue(false)
 await vi.advanceTimersByTimeAsync(15000);await flushPromises()
 expect(api.candidates).toHaveBeenCalledTimes(2)
})
it('resets candidate pagination with a single fetch when either filter changes', async () => {
 api.candidates.mockResolvedValue({items:Array.from({length:50}, (_, i) => ({...candidate,candidate_id:`c${i}`}))})
 const w = await render()
 for (const [index, value] of [[0, 'openai'], [1, 'rejected']] as const) {
   await w.findAll('button').find(b => b.text() === 'Next')!.trigger('click');await flushPromises()
   expect(api.candidates).toHaveBeenLastCalledWith(expect.any(String),expect.any(String),50,50,expect.any(AbortSignal))
   api.candidates.mockClear()
   w.findAllComponents(Select)[index]!.vm.$emit('update:modelValue', value);await flushPromises()
   expect(api.candidates).toHaveBeenCalledTimes(1)
   expect(api.candidates).toHaveBeenLastCalledWith(expect.any(String),expect.any(String),50,0,expect.any(AbortSignal))
 }
})

it('collapses saved configuration, expands incomplete channels and exposes saved channel status', async () => {
 const w = await render()
 expect(w.get('form').isVisible()).toBe(false)
 expect(w.get('[data-test=analyzer-channel-status]').text()).toBe('Channel enabled')
 expect(w.get('[data-test=run-analyzer]').classes()).toContain('btn-primary')
 await w.get('[data-test=toggle-analyzer-config]').trigger('click')
 expect(w.get('form').isVisible()).toBe(true)
 expect(w.get('[data-test=toggle-analyzer-config]').attributes('aria-expanded')).toBe('true')
 api.get.mockResolvedValue({config:{...config,has_api_key:false},jobs:[]})
 await w.get('[data-test=reload-analyzer]').trigger('click');await flushPromises()
 expect(w.get('form').isVisible()).toBe(true)
 expect(w.get('[data-test=analyzer-channel-status]').text()).toBe('Channel not configured')
 await w.get('[data-test=analyzer-reason]').setValue('configure analysis channel')
 await w.get('form').trigger('submit');await flushPromises()
 expect(w.get('form').isVisible()).toBe(false)
})
it.each(['base_url','model','has_api_key'] as const)('expands configuration when %s is missing', async field => {
 api.get.mockResolvedValue({config:{...config,[field]:field === 'has_api_key' ? false : ''},jobs:[]})
 const w = await render()
 expect(w.get('form').isVisible()).toBe(true)
 expect(w.get('[data-test=run-analyzer]').attributes('disabled')).toBeDefined()
})
it('shows precise failed-test diagnostics as an alert and successful latency in green', async () => {
 const w = await render()
 await w.get('[data-test=toggle-analyzer-config]').trigger('click')
 api.test.mockResolvedValue({connected:false,latency_ms:12,error_message:'upstream rejected API key (HTTP 401)'})
 await w.get('[data-test=test-analyzer]').trigger('click');await flushPromises()
 expect(w.get('[role=alert]').text()).toBe('Connection test failed: upstream rejected API key (HTTP 401)')
 expect(w.find('[role=status]').exists()).toBe(false)
 api.test.mockRejectedValue({status:400,message:'HTTPS port 443 required'})
 await w.get('[data-test=test-analyzer]').trigger('click');await flushPromises()
 expect(w.get('[role=alert]').text()).toBe('Connection test failed: HTTPS port 443 required')
 api.test.mockResolvedValue({connected:true,latency_ms:25,error_message:''})
 await w.get('[data-test=test-analyzer]').trigger('click');await flushPromises()
 expect(w.find('[role=alert]').exists()).toBe(false)
 expect(w.get('[role=status]').text()).toContain('25 ms')
 expect(w.get('[role=status]').classes()).toContain('text-emerald-700')
})
