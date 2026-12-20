import '@astryxdesign/core/reset.css'
import '@astryxdesign/core/astryx.css'
import '@astryxdesign/theme-neutral/theme.css'
import './theme.css'

import { Theme } from '@astryxdesign/core/theme'
import { neutralTheme } from '@astryxdesign/theme-neutral/built'
import { createRoot } from 'react-dom/client'

import { InternationalizationProvider } from '@astryxdesign/core/i18n'
import fr from '@astryxdesign/core/locales/fr-FR.generated.js'
import { App, Closed } from './App'
import { HttpConclaveClient } from './client/HttpConclaveClient'

const client = new HttpConclaveClient()
const root = createRoot(document.getElementById('root')!)
client.bootstrap().then(
  () => show(true),
  () => show(false),
)

function show(open: boolean) {
  root.render(
    <InternationalizationProvider locale="fr-FR" messages={{ 'fr-FR': fr }}>
      <Theme theme={neutralTheme} mode="dark">
        {open ? <App client={client} /> : <Closed />}
      </Theme>
    </InternationalizationProvider>,
  )
}
