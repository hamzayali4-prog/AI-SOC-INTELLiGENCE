import { decryptSecret, validateExternalServiceUrl } from '../security/auth.ts';

export interface SiemConnectorTestResult {
  success: boolean;
  mode: 'live' | 'demo';
  provider: string;
  statusLabel: string;
  message: string;
  details?: Record<string, unknown>;
  requiredPermissions: string[];
  testedAt: string;
}

export const SIEM_PERMISSION_DOCS: Record<string, { officialApi: string; requiredPermissions: string[] }> = {
  wazuh: {
    officialApi: 'Wazuh Manager REST API (v4.x) — POST /security/user/authenticate & GET /agents',
    requiredPermissions: ['agents:read', 'security:read', 'cluster:read', 'indexer:wazuh-alerts-read'],
  },
  splunk: {
    officialApi: 'Splunk Enterprise REST API (8089) & HTTP Event Collector (8088)',
    requiredPermissions: ['search', 'list_inputs', 'indexes_list', 'rest_properties_get'],
  },
  sentinel: {
    officialApi: 'Microsoft Sentinel / Azure Management API (2023-02-01) & Entra ID OAuth2 Client Credentials',
    requiredPermissions: ['Microsoft.SecurityInsights/incidents/read', 'Microsoft.OperationalInsights/workspaces/query/read'],
  },
  suricata: {
    officialApi: 'Suricata EVE JSON Log Stream / Filebeat Forwarder',
    requiredPermissions: ['eve-json:read'],
  },
  zeek: {
    officialApi: 'Zeek JSON Telemetry Logs (conn.log, dns.log, ssl.log)',
    requiredPermissions: ['zeek-logs:read'],
  },
};

export async function testSiemConnector(params: {
  provider: string;
  mode: string;
  config: Record<string, unknown>;
  encryptedSecret?: string | null;
}): Promise<SiemConnectorTestResult> {
  const { provider, mode, config, encryptedSecret } = params;
  const docs = SIEM_PERMISSION_DOCS[provider] ?? { officialApi: 'Custom Connector', requiredPermissions: [] };
  const testedAt = new Date().toISOString();

  if (mode === 'demo' || !encryptedSecret) {
    return {
      success: true,
      mode: 'demo',
      provider,
      statusLabel: 'DEMO MODE',
      message: `${provider.toUpperCase()} is operating in simulated DEMO mode. Configure valid endpoint URL and credentials to test live connectivity.`,
      requiredPermissions: docs.requiredPermissions,
      details: { officialApi: docs.officialApi },
      testedAt,
    };
  }

  const secret = decryptSecret(encryptedSecret);
  if (!secret) {
    return {
      success: false,
      mode: 'live',
      provider,
      statusLabel: 'NOT CONFIGURED',
      message: 'Stored credential could not be decrypted or is empty.',
      requiredPermissions: docs.requiredPermissions,
      testedAt,
    };
  }

  if (provider === 'wazuh') {
    const apiUrl = String(config.apiUrl || '');
    const username = String(config.username || '');
    const urlCheck = validateExternalServiceUrl(apiUrl);
    if (!urlCheck.valid || !urlCheck.url) {
      return {
        success: false,
        mode: 'live',
        provider,
        statusLabel: 'BLOCKED / UNREACHABLE',
        message: urlCheck.reason || 'Invalid Wazuh API URL',
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    }

    try {
      const authUrl = new URL('/security/user/authenticate', urlCheck.url).toString();
      const basic = Buffer.from(`${username}:${secret}`).toString('base64');
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const resp = await fetch(authUrl, {
        method: 'POST',
        headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/json' },
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!resp.ok) {
        return {
          success: false,
          mode: 'live',
          provider,
          statusLabel: `HTTP ${resp.status}`,
          message: `Wazuh authentication failed with status ${resp.status}. Verify API role permissions.`,
          requiredPermissions: docs.requiredPermissions,
          testedAt,
        };
      }
      const data = (await resp.json()) as { data?: { token?: string } };
      return {
        success: Boolean(data?.data?.token),
        mode: 'live',
        provider,
        statusLabel: 'CONNECTED',
        message: 'Successfully authenticated with Wazuh Manager REST API.',
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    } catch (err) {
      return {
        success: false,
        mode: 'live',
        provider,
        statusLabel: 'UNREACHABLE',
        message: `Wazuh endpoint unreachable: ${err instanceof Error ? err.message : 'Network error'}`,
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    }
  }

  if (provider === 'splunk') {
    const managementUrl = String(config.managementUrl || '');
    const urlCheck = validateExternalServiceUrl(managementUrl);
    if (!urlCheck.valid || !urlCheck.url) {
      return {
        success: false,
        mode: 'live',
        provider,
        statusLabel: 'BLOCKED / UNREACHABLE',
        message: urlCheck.reason || 'Invalid Splunk Management URL',
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    }

    try {
      const infoUrl = new URL('/services/server/info?output_mode=json', urlCheck.url).toString();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const resp = await fetch(infoUrl, {
        headers: { Authorization: `Bearer ${secret}` },
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!resp.ok) {
        return {
          success: false,
          mode: 'live',
          provider,
          statusLabel: `HTTP ${resp.status}`,
          message: `Splunk REST API returned status ${resp.status}. Verify bearer token and capabilities.`,
          requiredPermissions: docs.requiredPermissions,
          testedAt,
        };
      }
      return {
        success: true,
        mode: 'live',
        provider,
        statusLabel: 'CONNECTED',
        message: 'Splunk Enterprise management endpoint verified.',
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    } catch (err) {
      return {
        success: false,
        mode: 'live',
        provider,
        statusLabel: 'UNREACHABLE',
        message: `Splunk endpoint unreachable: ${err instanceof Error ? err.message : 'Network error'}`,
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    }
  }

  if (provider === 'sentinel') {
    const tenantId = String(config.tenantId || '');
    const clientId = String(config.clientId || '');
    if (!tenantId || !clientId) {
      return {
        success: false,
        mode: 'live',
        provider,
        statusLabel: 'NOT CONFIGURED',
        message: 'Tenant ID and Application Client ID are required for Microsoft Entra ID authentication.',
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    }
    try {
      const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
      const body = new URLSearchParams({
        client_id: clientId,
        client_secret: secret,
        scope: 'https://management.azure.com/.default',
        grant_type: 'client_credentials',
      });
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const resp = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!resp.ok) {
        return {
          success: false,
          mode: 'live',
          provider,
          statusLabel: `HTTP ${resp.status}`,
          message: `Azure AD token acquisition failed (${resp.status}). Verify Tenant ID, Client ID, and Secret.`,
          requiredPermissions: docs.requiredPermissions,
          testedAt,
        };
      }
      return {
        success: true,
        mode: 'live',
        provider,
        statusLabel: 'CONNECTED',
        message: 'Microsoft Sentinel Entra ID token verified.',
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    } catch (err) {
      return {
        success: false,
        mode: 'live',
        provider,
        statusLabel: 'UNREACHABLE',
        message: `Microsoft login endpoint error: ${err instanceof Error ? err.message : 'Network error'}`,
        requiredPermissions: docs.requiredPermissions,
        testedAt,
      };
    }
  }

  return {
    success: true,
    mode: 'demo',
    provider,
    statusLabel: 'PASSIVE LOG STREAM',
    message: `${provider.toUpperCase()} collector expects log forwarding from on-premises sensor.`,
    requiredPermissions: docs.requiredPermissions,
    testedAt,
  };
}
