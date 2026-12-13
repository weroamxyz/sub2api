import { afterEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, mount } from '@vue/test-utils'
import Select from '../Select.vue'
import Toggle from '../Toggle.vue'
import ProxySelector from '../ProxySelector.vue'
import type { Proxy } from '@/types'

vi.mock('vue-i18n', () => ({ useI18n: () => ({ t: (key: string) => key }) }))
vi.mock('@/api/admin', () => ({ adminAPI: { proxies: { testProxy: vi.fn() } } }))
enableAutoUnmount(afterEach)

describe('selectors disabled while open', () => {
  it('closes an open Select and can reopen when enabled again', async () => {
    const wrapper = mount(Select, {
      props: { modelValue: 1, options: [{ value: 1, label: 'One' }, { value: 2, label: 'Two' }] },
      global: { stubs: { Teleport: true, Transition: true } },
    })
    await wrapper.get('.select-trigger').trigger('click')
    expect(wrapper.find('[role="listbox"]').exists()).toBe(true)
    await wrapper.setProps({ disabled: true })
    expect(wrapper.find('[role="listbox"]').exists()).toBe(false)
    expect(wrapper.emitted('update:modelValue')).toBeUndefined()
    await wrapper.setProps({ disabled: false })
    await wrapper.get('.select-trigger').trigger('click')
    expect(wrapper.find('[role="listbox"]').exists()).toBe(true)
  })

  it('closes an open proxy picker when the account form becomes disabled', async () => {
    const wrapper = mount(ProxySelector, {
      props: { modelValue: null, proxies: [{ id: 1, name: 'Proxy', host: 'localhost', port: 8080, protocol: 'http' } as Proxy] },
      global: { stubs: { Transition: true } },
    })
    await wrapper.get('.select-trigger').trigger('click')
    expect(wrapper.find('.select-dropdown').exists()).toBe(true)
    await wrapper.setProps({ disabled: true })
    expect(wrapper.find('.select-dropdown').exists()).toBe(false)
    expect(wrapper.emitted('update:modelValue')).toBeUndefined()
  })
})


describe('Toggle disabled state', () => {
  it('preserves switch semantics and forwarded labels while blocking disabled interaction', async () => {
    const wrapper = mount(Toggle, { props: {modelValue: false}, attrs: {'aria-label': 'Example switch', 'data-test': 'example-toggle'} })
    const button = wrapper.get('button')
    expect(button.attributes()).toMatchObject({role: 'switch', 'aria-checked': 'false', 'aria-label': 'Example switch', 'data-test': 'example-toggle'})
    await button.trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([[true]])
    await wrapper.setProps({modelValue: true, disabled: true})
    expect(button.attributes('disabled')).toBeDefined()
    expect(button.attributes('aria-checked')).toBe('true')
    await button.trigger('click')
    expect(wrapper.emitted('update:modelValue')).toHaveLength(1)
    await wrapper.setProps({disabled: false})
    await button.trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([[true], [false]])
  })
})
