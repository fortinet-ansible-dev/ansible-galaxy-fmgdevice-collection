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
module: fmgd_system_resourcelimits
short_description: Configure resource limits.
version_added: "1.3.0"
extends_documentation_fragment:
  - fortinet.fmgdevice.general
  - fortinet.fmgdevice.general.partial_crud
options:
  device:
    description: The parameter (device) in requested url.
    type: str
    required: true
  system_resourcelimits:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      custom_service:
        aliases: ['custom-service']
        type: int
        description: Maximum number of firewall custom services.
      dialup_tunnel:
        aliases: ['dialup-tunnel']
        type: int
        description: Maximum number of dial-up tunnels.
      firewall_address:
        aliases: ['firewall-address']
        type: int
        description: Maximum number of firewall addresses
      firewall_addrgrp:
        aliases: ['firewall-addrgrp']
        type: int
        description: Maximum number of firewall address groups
      firewall_policy:
        aliases: ['firewall-policy']
        type: int
        description: Maximum number of firewall policies
      ipsec_phase1:
        aliases: ['ipsec-phase1']
        type: int
        description: Maximum number of VPN IPsec phase1 tunnels.
      ipsec_phase1_interface:
        aliases: ['ipsec-phase1-interface']
        type: int
        description: Maximum number of VPN IPsec phase1 interface tunnels.
      ipsec_phase2:
        aliases: ['ipsec-phase2']
        type: int
        description: Maximum number of VPN IPsec phase2 tunnels.
      ipsec_phase2_interface:
        aliases: ['ipsec-phase2-interface']
        type: int
        description: Maximum number of VPN IPsec phase2 interface tunnels.
      log_disk_quota:
        aliases: ['log-disk-quota']
        type: int
        description: Log disk quota in megabytes
      onetime_schedule:
        aliases: ['onetime-schedule']
        type: int
        description: Maximum number of firewall one-time schedules.
      proxy:
        type: int
        description: Maximum number of concurrent proxy users.
      recurring_schedule:
        aliases: ['recurring-schedule']
        type: int
        description: Maximum number of firewall recurring schedules.
      service_group:
        aliases: ['service-group']
        type: int
        description: Maximum number of firewall service groups.
      session:
        type: int
        description: Maximum number of sessions.
      sslvpn:
        type: int
        description: Maximum number of Agentless VPN.
      user:
        type: int
        description: Maximum number of local users.
      user_group:
        aliases: ['user-group']
        type: int
        description: Maximum number of user groups.
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure resource limits.
      fortinet.fmgdevice.fmgd_system_resourcelimits:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        system_resourcelimits:
          # custom_service: <integer>
          # dialup_tunnel: <integer>
          # firewall_address: <integer>
          # firewall_addrgrp: <integer>
          # firewall_policy: <integer>
          # ipsec_phase1: <integer>
          # ipsec_phase1_interface: <integer>
          # ipsec_phase2: <integer>
          # ipsec_phase2_interface: <integer>
          # log_disk_quota: <integer>
          # onetime_schedule: <integer>
          # proxy: <integer>
          # recurring_schedule: <integer>
          # service_group: <integer>
          # session: <integer>
          # sslvpn: <integer>
          # user: <integer>
          # user_group: <integer>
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
        '/pm/config/device/{device}/global/system/resource-limits'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'system_resourcelimits': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'custom-service': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'dialup-tunnel': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'firewall-address': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'firewall-addrgrp': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'firewall-policy': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'ipsec-phase1': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'ipsec-phase1-interface': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'ipsec-phase2': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'ipsec-phase2-interface': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'log-disk-quota': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'onetime-schedule': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'proxy': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'recurring-schedule': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'service-group': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'session': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'sslvpn': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'user': {'v_range': [['8.0.1', '']], 'type': 'int'},
                'user-group': {'v_range': [['8.0.1', '']], 'type': 'int'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('partial crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'system_resourcelimits'),
                           supports_check_mode=True)
    if not module._socket_path:
        module.fail_json(msg='MUST RUN IN HTTPAPI MODE')
    connection = Connection(module._socket_path)
    fmgd = NAPIManager('partial crud', module_arg_spec, urls_list,
                       None, 'data', module, connection)
    fmgd.process_partial_crud()
    module.exit_json(meta=module.params)


if __name__ == '__main__':
    main()
