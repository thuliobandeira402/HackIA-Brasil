import type { ComponentPropsWithoutRef } from 'react'

export const routeChange = 'sentinel:routechange'

export function navigateTo(href: '/' | '/auditoria') {
  window.history.pushState(null, '', href)
  window.dispatchEvent(new Event(routeChange))
}

export function RouteLink({
  href,
  ...props
}: Omit<ComponentPropsWithoutRef<'a'>, 'href' | 'onClick'> & {
  href: '/' | '/auditoria'
}) {
  return (
    <a
      {...props}
      href={href}
      onClick={(event) => {
        if (
          event.defaultPrevented || event.button !== 0 || event.metaKey ||
          event.ctrlKey || event.shiftKey || event.altKey ||
          (props.target && props.target !== '_self')
        ) return

        event.preventDefault()
        navigateTo(href)
      }}
    />
  )
}
