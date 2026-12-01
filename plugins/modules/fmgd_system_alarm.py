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
module: fmgd_system_alarm
short_description: Configure alarm.
version_added: "1.3.0"
extends_documentation_fragment:
  - fortinet.fmgdevice.general
  - fortinet.fmgdevice.general.partial_crud
options:
  device:
    description: The parameter (device) in requested url.
    type: str
    required: true
  vdom:
    description: The parameter (vdom) in requested url.
    type: str
    required: true
  system_alarm:
    description: The top level parameters set.
    required: false
    type: dict
    suboptions:
      audible:
        type: str
        description: Enable/disable audible alarm.
        choices: ['disable', 'enable']
      groups:
        type: list
        elements: dict
        description: Groups.
        suboptions:
          admin_auth_failure_threshold:
            aliases: ['admin-auth-failure-threshold']
            type: int
            description: Admin authentication failure threshold.
          admin_auth_lockout_threshold:
            aliases: ['admin-auth-lockout-threshold']
            type: int
            description: Admin authentication lockout threshold.
          decryption_failure_threshold:
            aliases: ['decryption-failure-threshold']
            type: int
            description: Decryption failure threshold.
          encryption_failure_threshold:
            aliases: ['encryption-failure-threshold']
            type: int
            description: Encryption failure threshold.
          fw_policy_id:
            aliases: ['fw-policy-id']
            type: int
            description: Firewall policy ID.
          fw_policy_id_threshold:
            aliases: ['fw-policy-id-threshold']
            type: int
            description: Firewall policy ID threshold.
          fw_policy_violations:
            aliases: ['fw-policy-violations']
            type: list
            elements: dict
            description: Fw policy violations.
            suboptions:
              dst_ip:
                aliases: ['dst-ip']
                type: str
                description: Destination IP
              dst_port:
                aliases: ['dst-port']
                type: int
                description: Destination port
              id:
                type: int
                description: Firewall policy violations ID.
              src_ip:
                aliases: ['src-ip']
                type: str
                description: Source IP
              src_port:
                aliases: ['src-port']
                type: int
                description: Source port
              threshold:
                type: int
                description: Firewall policy violation threshold.
          id:
            type: int
            description: Group ID.
          log_full_warning_threshold:
            aliases: ['log-full-warning-threshold']
            type: int
            description: Log full warning threshold.
          period:
            type: int
            description: Time period in seconds
          replay_attempt_threshold:
            aliases: ['replay-attempt-threshold']
            type: int
            description: Replay attempt threshold.
          self_test_failure_threshold:
            aliases: ['self-test-failure-threshold']
            type: int
            description: Self-test failure threshold.
          user_auth_failure_threshold:
            aliases: ['user-auth-failure-threshold']
            type: int
            description: User authentication failure threshold.
          user_auth_lockout_threshold:
            aliases: ['user-auth-lockout-threshold']
            type: int
            description: User authentication lockout threshold.
      status:
        type: str
        description: Enable/disable alarm.
        choices: ['disable', 'enable']
'''

EXAMPLES = '''
- name: Example playbook (generated based on argument schema)
  hosts: fortimanagers
  connection: httpapi
  gather_facts: false
  tasks:
    - name: Configure alarm.
      fortinet.fmgdevice.fmgd_system_alarm:
        # workspace_locking_adom: <global or your adom name>
        device: <your own value>
        vdom: <your own value>
        system_alarm:
          # audible: <value in [disable, enable]>
          # groups:
          #   - admin_auth_failure_threshold: <integer>
          #     admin_auth_lockout_threshold: <integer>
          #     decryption_failure_threshold: <integer>
          #     encryption_failure_threshold: <integer>
          #     fw_policy_id: <integer>
          #     fw_policy_id_threshold: <integer>
          #     fw_policy_violations:
          #       - dst_ip: <string>
          #         dst_port: <integer>
          #         id: <integer>
          #         src_ip: <string>
          #         src_port: <integer>
          #         threshold: <integer>
          #     id: <integer>
          #     log_full_warning_threshold: <integer>
          #     period: <integer>
          #     replay_attempt_threshold: <integer>
          #     self_test_failure_threshold: <integer>
          #     user_auth_failure_threshold: <integer>
          #     user_auth_lockout_threshold: <integer>
          # status: <value in [disable, enable]>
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
        '/pm/config/device/{device}/vdom/{vdom}/system/alarm'
    ]
    module_arg_spec = {
        'device': {'required': True, 'type': 'str'},
        'vdom': {'required': True, 'type': 'str'},
        'system_alarm': {
            'type': 'dict', 'v_range': [['8.0.1', '']],
            'options': {
                'audible': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'},
                'groups': {
                    'v_range': [['8.0.1', '']],
                    'type': 'list',
                    'options': {
                        'admin-auth-failure-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'admin-auth-lockout-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'decryption-failure-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'encryption-failure-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'fw-policy-id': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'fw-policy-id-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'fw-policy-violations': {
                            'v_range': [['8.0.1', '']],
                            'type': 'list',
                            'options': {
                                'dst-ip': {'v_range': [['8.0.1', '']], 'type': 'str'},
                                'dst-port': {'v_range': [['8.0.1', '']], 'type': 'int'},
                                'id': {'v_range': [['8.0.1', '']], 'type': 'int'},
                                'src-ip': {'v_range': [['8.0.1', '']], 'type': 'str'},
                                'src-port': {'v_range': [['8.0.1', '']], 'type': 'int'},
                                'threshold': {'v_range': [['8.0.1', '']], 'type': 'int'}
                            },
                            'elements': 'dict'
                        },
                        'id': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'log-full-warning-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'period': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'replay-attempt-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'self-test-failure-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'user-auth-failure-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'},
                        'user-auth-lockout-threshold': {'v_range': [['8.0.1', '']], 'type': 'int'}
                    },
                    'elements': 'dict'
                },
                'status': {'v_range': [['8.0.1', '']], 'choices': ['disable', 'enable'], 'type': 'str'}
            }
        }
    }

    module_option_spec = get_module_arg_spec('partial crud')
    module_arg_spec.update(module_option_spec)
    check_galaxy_version(module_arg_spec)
    module = AnsibleModule(argument_spec=check_parameter_bypass(module_arg_spec, 'system_alarm'),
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
