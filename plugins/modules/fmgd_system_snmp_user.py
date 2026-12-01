#!/usr/bin/python
from __future__ import absolute_import, division, print_function
# Copyright 2019-2024 Fortinet, Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

__metaclass__ = type

ANSIBLE_METADATA = {'status': ['preview'],
                    'supported_by': 'community',
                    'metadata_version': '1.1'}

DOCUMENTATION = '''
---
module: fmgd_system_snmp_user
short_description: SNMP user configuration.
version_added: "1.0.0"
extends_documentation_fragment:
  - fortinet.fmgdevice.general
  - fortinet.fmgdevice.general.full_crud
options:
  device:
    description: The parameter (device) in requested url.
    type: str
    required: true
  system_snmp_user:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      auth_proto:
        aliases: ['auth-proto']
        type: str
        description: Authentication protocol.
        choices: ['md5', 'sha', 'sha224', 'sha256', 'sha384', 'sha512']
      auth_pwd:
        aliases: ['auth-pwd']
        type: list
        elements: str
        description: Password for authentication protocol.
      events:
        type: list
        elements: str
        description: SNMP notifications
        choices: ['cpu-high', 'mem-low', 'log-full', 'intf-ip', 'vpn-tun-up', 'vpn-tun-down',
                  'ha-switch', 'fm-conf-change', 'ips-signature', 'ips-anomaly',
                  'temperature-high', 'voltage-alert', 'av-virus', 'av-oversize', 'av-pattern',
                  'av-fragmented', 'ha-hb-failure', 'fan-failure', 'ha-member-up',
                  'ha-member-down', 'ent-conf-change', 'av-conserve', 'av-bypass',
                  'av-oversize-passed', 'av-oversize-blocked', 'ips-pkg-update', 'fm-if-change',
                  'power-supply-failure', 'amc-bypass', 'faz-disconnect', 'bgp-established',
                  'bgp-backward-transition', 'wc-ap-up', 'wc-ap-down', 'fswctl-session-up',
                  'fswctl-session-down', 'ips-fail-open', 'load-balance-real-server-down',
                  'device-new', 'enter-intf-bypass', 'exit-intf-bypass', 'per-cpu-high',
                  'power-blade-down', 'confsync_failure', 'dhcp', 'pool-usage',
                  'power-redundancy-degrade', 'power-redundancy-failure', 'ospf-nbr-state-change',
                  'ospf-virtnbr-state-change', 'disk-failure', 'disk-overload',
                  'faz-main-failover', 'faz-alt-failover', 'slbc', 'faz', 'power-supply',
                  'ippool', 'interface', 'security_level_change', 'cert-expiry', 'dio', 'sensor',
                  'bfd', 'fsso']
      ha_direct:
        aliases: ['ha-direct']
        type: str
        description: Enable/disable direct management of HA cluster members.
        choices: ['disable', 'enable']
      mib_view:
        aliases: ['mib-view']
        type: list
        elements: str
        description: SNMP access control MIB view.
      name:
        type: str
        description: SNMP user name.
        required: true
      notify_hosts:
        aliases: ['notify-hosts']
        type: list
        elements: str
        description: SNMP managers to send notifications
      notify_hosts6:
        aliases: ['notify-hosts6']
        type: list
        elements: str
        description: IPv6 SNMP managers to send notifications
      priv_proto:
        aliases: ['priv-proto']
        type: str
        description: Privacy
        choices: ['aes', 'des', 'aes256', 'aes256cisco']
      priv_pwd:
        aliases: ['priv-pwd']
        type: list
        elements: str
        description: Password for privacy
      queries:
        type: str
        description: Enable/disable SNMP queries for this user.
        choices: ['disable', 'enable']
      query_port:
        aliases: ['query-port']
        type: int
        description: SNMPv3 query port
      security_level:
        aliases: ['security-level']
        type: str
        description: Security level for message authentication and encryption.
        choices: ['no-auth-no-priv', 'auth-no-priv', 'auth-priv']
      source_ip:
        aliases: ['source-ip']
        type: str
        description: Source IP for SNMP trap.
      source_ipv6:
        aliases: ['source-ipv6']
        type: str
        description: Source IPv6 for SNMP trap.
      status:
        type: str
        description: Enable/disable this SNMP user.
        choices: ['disable', 'enable']
      trap_lport:
        aliases: ['trap-lport']
        type: int
        description: SNMPv3 local trap port
      trap_rport:
        aliases: ['trap-rport']
        type: int
        description: SNMPv3 trap remote port
      trap_status:
        aliases: ['trap-status']
        type: str
        description: Enable/disable traps for this SNMP user.
        choices: ['disable', 'enable']
      vdoms:
        type: list
        elements: str
        description: SNMP access control VDOMs.
      interface:
        type: list
        elements: str
        description: Specify outgoing interface to reach server.
      interface_select_method:
        aliases: ['interface-select-method']
        type: str
        description: Specify how to select outgoing interface to reach server.
        choices: ['auto', 'sdwan', 'specify']
      vrf_select:
        aliases: ['vrf-select']
        type: int
        description: VRF ID used for connection to server.
      source_ip_interface:
        aliases: ['source-ip-interface']
        type: list
        elements: str
        description: Source IP interface for SNMP traps.
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: SNMP user configuration.
      fortinet.fmgdevice.fmgd_system_snmp_user:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        state: present # <value in [present, absent]>
        system_snmp_user:
          name: "your value" # Required variable, string
          # auth_proto: <value in [md5, sha, sha224, ...]>
          # auth_pwd: <list or string>
          # events: ["cpu-high", "mem-low", "log-full", "intf-ip", "vpn-tun-up", "vpn-tun-down",
          #          "ha-switch", "fm-conf-change", "ips-signature", "ips-anomaly",
          #          "temperature-high", "voltage-alert", "av-virus", "av-oversize", "av-pattern",
          #          "av-fragmented", "ha-hb-failure", "fan-failure", "ha-member-up",
          #          "ha-member-down", "ent-conf-change", "av-conserve", "av-bypass",
          #          "av-oversize-passed", "av-oversize-blocked", "ips-pkg-update",
          #          "fm-if-change", "power-supply-failure", "amc-bypass", "faz-disconnect",
          #          "bgp-established", "bgp-backward-transition", "wc-ap-up", "wc-ap-down",
          #          "fswctl-session-up", "fswctl-session-down", "ips-fail-open",
          #          "load-balance-real-server-down", "device-new", "enter-intf-bypass",
          #          "exit-intf-bypass", "per-cpu-high", "power-blade-down", "confsync_failure",
          #          "dhcp", "pool-usage", "power-redundancy-degrade", "power-redundancy-failure",
          #          "ospf-nbr-state-change", "ospf-virtnbr-state-change", "disk-failure",
          #          "disk-overload", "faz-main-failover", "faz-alt-failover", "slbc", "faz",
          #          "power-supply", "ippool", "interface", "security_level_change",
          #          "cert-expiry", "dio", "sensor", "bfd", "fsso"]
          # ha_direct: <value in [disable, enable]>
          # mib_view: <list or string>
          # notify_hosts: <list or string>
          # notify_hosts6: <list or string>
          # priv_proto: <value in [aes, des, aes256, ...]>
          # priv_pwd: <list or string>
          # queries: <value in [disable, enable]>
          # query_port: <integer>
          # security_level: <value in [no-auth-no-priv, auth-no-priv, auth-priv]>
          # source_ip: <string>
          # source_ipv6: <string>
          # status: <value in [disable, enable]>
          # trap_lport: <integer>
          # trap_rport: <integer>
          # trap_status: <value in [disable, enable]>
          # vdoms: <list or string>
          # interface: <list or string>
          # interface_select_method: <value in [auto, sdwan, specify]>
          # vrf_select: <integer>
          # source_ip_interface: <list or string>
'''

RETURN = '''
meta:
  description: The result of the request.
  type: dict
  returned: always
  contains:
    request_url:
      description: The full url requested.
      returned: always
      type: str
      sample: /sys/login/user
    response_code:
      description: The status of api request.
      returned: always
      type: int
      sample: 0
    response_data:
      description: The api response.
      type: list
      returned: always
    response_message:
      description: The descriptive message of the api response.
      type: str
      returned: always
      sample: OK.
    system_information:
      description: The information of the target system.
      type: dict
      returned: always
rc:
  description: The status the request.
  type: int
  returned: always
  sample: 0
version_check_warning:
  description: Warning if the parameters used in the playbook are not supported by the current FortiManager version.
  type: list
  returned: complex
'''
from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.connection import Connection
from ansible_collections.fortinet.fmgdevice.plugins.module_utils.napi import NAPIManager, check_galaxy_version, check_parameter_bypass
from ansible_collections.fortinet.fmgdevice.plugins.module_utils.common import get_module_arg_spec


def main():
    urls_list = [
        '/pm/config/device/{device}/global/system/snmp/user'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'system_snmp_user': {
            'type': 'dict', 'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
            'options': {
                'auth-proto': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'choices': ['md5', 'sha', 'sha224', 'sha256', 'sha384', 'sha512'],
                    'type': 'str'
                },
                'auth-pwd': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'list', 'elements': 'str'},
                'events': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'type': 'list',
                    'choices': [
                        'cpu-high', 'mem-low', 'log-full', 'intf-ip', 'vpn-tun-up', 'vpn-tun-down', 'ha-switch', 'fm-conf-change', 'ips-signature',
                        'ips-anomaly', 'temperature-high', 'voltage-alert', 'av-virus', 'av-oversize', 'av-pattern', 'av-fragmented', 'ha-hb-failure',
                        'fan-failure', 'ha-member-up', 'ha-member-down', 'ent-conf-change', 'av-conserve', 'av-bypass', 'av-oversize-passed',
                        'av-oversize-blocked', 'ips-pkg-update', 'fm-if-change', 'power-supply-failure', 'amc-bypass', 'faz-disconnect',
                        'bgp-established', 'bgp-backward-transition', 'wc-ap-up', 'wc-ap-down', 'fswctl-session-up', 'fswctl-session-down',
                        'ips-fail-open', 'load-balance-real-server-down', 'device-new', 'enter-intf-bypass', 'exit-intf-bypass', 'per-cpu-high',
                        'power-blade-down', 'confsync_failure', 'dhcp', 'pool-usage', 'power-redundancy-degrade', 'power-redundancy-failure',
                        'ospf-nbr-state-change', 'ospf-virtnbr-state-change', 'disk-failure', 'disk-overload', 'faz-main-failover', 'faz-alt-failover',
                        'slbc', 'faz', 'power-supply', 'ippool', 'interface', 'security_level_change', 'cert-expiry', 'dio', 'sensor', 'bfd', 'fsso'
                    ],
                    'elements': 'str'
                },
                'ha-direct': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'mib-view': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'list', 'elements': 'str'},
                'name': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'required': True, 'type': 'str'},
                'notify-hosts': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'list', 'elements': 'str'},
                'notify-hosts6': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'list', 'elements': 'str'},
                'priv-proto': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['aes', 'des', 'aes256', 'aes256cisco'], 'type': 'str'},
                'priv-pwd': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'list', 'elements': 'str'},
                'queries': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'query-port': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'int'},
                'security-level': {
                    'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']],
                    'choices': ['no-auth-no-priv', 'auth-no-priv', 'auth-priv'],
                    'type': 'str'
                },
                'source-ip': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'str'},
                'source-ipv6': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'str'},
                'status': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'trap-lport': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'int'},
                'trap-rport': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'int'},
                'trap-status': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'vdoms': {'v_range': [['7.2.6', '7.2.12'], ['7.4.3', '']], 'type': 'list', 'elements': 'str'},
                'interface': {'v_range': [['7.6.0', '']], 'type': 'list', 'elements': 'str'},
                'interface-select-method': {'v_range': [['7.6.0', '']], 'choices': ['auto', 'sdwan', 'specify'], 'type': 'str'},
                'vrf-select': {'v_range': [['7.6.2', '']], 'type': 'int'},
                'source-ip-interface': {'v_range': [['8.0.1', '']], 'type': 'list', 'elements': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('full crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'system_snmp_user'),
                           supports_check_mode=True)
    if not module._socket_path:
        module.fail_json(msg='MUST RUN IN HTTPAPI MODE')
    connection = Connection(module._socket_path)
    fmgd = NAPIManager('full crud', module_arg_spec, urls_list,
                       'name', 'data', module, connection)
    fmgd.process_crud()
    module.exit_json(meta=module.params)


if __name__ == '__main__':
    main()
