<?php

/**
 * @file
 * PBB OpenID admin functions.
 */

/**
 * Administration settings form.
 */
function pbb_openid_settings_form($form, $form_state = NULL) {
  // Authorization server settings.
  $form['pbb_openid_server'] = array(
    '#type' => 'fieldset',
    '#title' => t('Server settings'),
  );
  $form['pbb_openid_server']['pbb_openid_auth_server'] = array(
    '#type' => 'textfield',
    '#title' => t('Authorization server'),
    '#description' => t('Enter address without slash at the end.'),
    '#default_value' => variable_get('pbb_openid_auth_server'),
  );
  $form['pbb_openid_server']['pbb_openid_client_id'] = array(
    '#type' => 'textfield',
    '#title' => t('Client ID'),
    '#default_value' => variable_get('pbb_openid_client_id'),
  );
  $form['pbb_openid_server']['pbb_openid_client_secret'] = array(
    '#type' => 'textfield',
    '#title' => t('Client secret'),
    '#default_value' => variable_get('pbb_openid_client_secret'),
  );

  // Endpoints settings.
  $form['pbb_openid_endpoints'] = array(
    '#type' => 'fieldset',
    '#title' => t('Endpoints'),
  );
  $form['pbb_openid_endpoints']['pbb_openid_endpoint_redirect_uri'] = array(
    '#type' => 'textfield',
    '#title' => t('Back redirect uri'),
    '#description' => t('Relative address without slash at the end.'),
    '#default_value' => variable_get('pbb_openid_endpoint_redirect_uri'),
  );
  $form['pbb_openid_endpoints']['pbb_openid_endpoint_login'] = array(
    '#type' => 'textfield',
    '#title' => t('Login'),
    '#default_value' => variable_get('pbb_openid_endpoint_login'),
  );
  $form['pbb_openid_endpoints']['pbb_openid_endpoint_logout'] = array(
    '#type' => 'textfield',
    '#title' => t('Logout'),
    '#default_value' => variable_get('pbb_openid_endpoint_logout'),
  );
  $form['pbb_openid_endpoints']['pbb_openid_endpoint_token'] = array(
    '#type' => 'textfield',
    '#title' => t('Token'),
    '#default_value' => variable_get('pbb_openid_endpoint_token'),
  );
  $form['pbb_openid_endpoints']['pbb_openid_endpoint_userinfo'] = array(
    '#type' => 'textfield',
    '#title' => t('User info'),
    '#default_value' => variable_get('pbb_openid_endpoint_userinfo'),
  );
  $form['pbb_openid_endpoints']['pbb_openid_endpoint_rpc'] = [
    '#type' => 'textfield',
    '#title' => t('OVAS server RPC'),
    '#default_value' => variable_get('pbb_openid_endpoint_rpc'),
  ];

  // Notifications settings.
  $form['pbb_openid_notifications'] = array(
    '#type' => 'fieldset',
    '#title' => t('Notifications settings'),
  );
  $form['pbb_openid_notifications']['pbb_openid_notifications_set'] = array(
    '#type' => 'checkbox',
    '#title' => t('Enable user notifications'),
    '#default_value' => variable_get('pbb_openid_notifications_set', 0),
  );

  $tokens = t('Tokens:');
  $user_name = t('User account name');
  $user_full_name = t('User full name');
  $password = t('Password');
  $edit_address = t('Edit user address');
  $address = t('Website address');
  $form['pbb_openid_notifications']['pbb_openid_add_user'] = array(
    '#type' => 'textarea',
    '#title' => t('New user notification text'),
    '#description' => $tokens . '<ul><li>[user] - ' . $user_name . '</li><li>[user_full_name] - ' . $user_full_name . '</li><li>[password] - ' . $password . '</li><li>[user_edit_path] - ' . $edit_address . '</li><li>[website] - ' . $address . '</li></ul>',
    '#default_value' => variable_get('pbb_openid_add_user'),
    '#states' => [
      'visible' => [
        'input[name="pbb_openid_notifications_set"]' => ['checked' => TRUE],
      ],
    ],
  );

  // Messages settings.
  $form['pbb_openid_messages'] = array(
    '#type' => 'fieldset',
    '#title' => t('Messages settings'),
  );
  $default = t('Leider besitzen Sie keine gültige Lizenz. Weitere Informationen zu Lizenzen finden Sie <a href="https://www.westermann.de/landing/georg">hier</a> !');
  $form['pbb_openid_messages']['pbb_openid_messages_license'] = array(
    '#type' => 'textarea',
    '#title' => t('User license not valid'),
    '#default_value' => variable_get('pbb_openid_messages_license', $default),
  );

  return system_settings_form($form);
}
