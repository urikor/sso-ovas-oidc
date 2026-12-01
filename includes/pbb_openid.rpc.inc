<?php

/**
 * @file
 * PBB OpenID JSON RPC functions.
 */

/**
 * Sends "Notify me" query.
 */
function pbb_openid_rpc_notify_me() {
  $openid_settings = pbb_openid_get_connect_settings();
  $tokens = pbb_openid_rpc_token($openid_settings);

  $response = pbb_openid_rpc_query($tokens, $openid_settings, 'notify_me', []);

  watchdog('pbb_openid_rpc', '"Notify me" query response:<br /><pre>@data</pre>', [
    '@data' => var_export($response, TRUE),
  ]);

  return (t('Sent "notify me" call, see response in dblog'));
}

/**
 * Requests for events of updated users from authorization server
 * and updates their ids on Drupal side.
 */
function pbb_openid_rpc_merge_accounts() {
  $openid_settings = pbb_openid_get_connect_settings();
  $tokens = pbb_openid_rpc_token($openid_settings);
  // Get events of updated users from authorization server.
  $events = pbb_openid_rpc_get_events($tokens, $openid_settings);
  if (!$events) {
    // No events.
    return;
  }

  foreach ($events as $event) {
    if (!isset($event['type']) || (isset($event['type']) && $event['type'] != 'merged')) {
      // Remove remote rpc notification event.
      pbb_openid_rpc_delete_event($event, $tokens, $openid_settings);

      continue;
    }

    watchdog('pbb_openid_rpc', 'Merged event @id:<br /><pre>@event</pre><br />', [
      '@event' => var_export($event, TRUE),
      '@id' => var_export($event['id'], TRUE),
    ]);

    $user_old_sub = 'aim-' . $event['event']['kunde_id_old'];
    $user_new_sub = 'aim-' . $event['kunde_id'];

    if ($user_new_sub == $user_old_sub) {
      watchdog('pbb_openid_rpc', t('New (@user_new_sub) and old (@user_old_sub) user ids the same.'), [
        '@user_new_sub' => $user_new_sub,
        '@user_old_sub' => $user_old_sub,
      ], WATCHDOG_WARNING);
      // Remove remote rpc notification event.
      pbb_openid_rpc_delete_event($event, $tokens, $openid_settings);

      continue;
    }

    // Load account by old username.
    $account = pbb_openid_connect_user_load_by_sub($user_old_sub);
    if (!$account) {
      watchdog('pbb_openid_rpc', t('Old user (@user_old_sub) not exists.'), [
        '@user_new_sub' => $user_new_sub,
        '@user_old_sub' => $user_old_sub,
      ], WATCHDOG_WARNING);
      // Remove remote rpc notification event.
      pbb_openid_rpc_delete_event($event, $tokens, $openid_settings);

      continue;
    }

    // Check if account with a new username exists.
    if (pbb_openid_connect_user_load_by_sub($user_new_sub)) {
      watchdog('pbb_openid_rpc', t('New user (@user_new_sub) already exists.'), [
        '@user_new_sub' => $user_new_sub,
        '@user_old_sub' => $user_old_sub,
      ], WATCHDOG_WARNING);
      // Remove remote rpc notification event.
      pbb_openid_rpc_delete_event($event, $tokens, $openid_settings);

      continue;
    }

    // Check if account with a new email exists.
    if (!empty($event['event']['user']['email'])) {
      $account_by_email = user_load_by_mail($event['event']['user']['email']);
      if ($account_by_email && !empty($account->uid) && $account->uid !== $account_by_email->uid) {
        watchdog('pbb_openid_rpc', t('User email (@email) already exists.'), [
          '@email' => $event['event']['user']['email'],
        ], WATCHDOG_WARNING);
        // Remove remote rpc notification event.
        pbb_openid_rpc_delete_event($event, $tokens, $openid_settings);

        continue;
      }
    }

    try {
      // Update username.
      watchdog('pbb_openid_rpc', 'Updating "@uid" user oidc_' . $user_old_sub . ' to ' . 'oidc_' . $user_new_sub, ['@uid' => $account->uid]);
      $account->name = 'oidc_' . $user_new_sub;

      // Update forename.
      if (isset($event['event']['user']['vorname'])) {
        watchdog('pbb_openid_rpc', 'Updating "@uid" user forename from "@old_name" to "@new_name"', [
          '@uid' => $account->uid,
          '@old_name' => !empty($account->field_user_forename[LANGUAGE_NONE][0]['value']) ? $account->field_user_forename[LANGUAGE_NONE][0]['value'] : '',
          '@new_name' => $event['event']['user']['vorname'],
        ]);
        $account->field_user_forename[LANGUAGE_NONE][0]['value'] = $event['event']['user']['vorname'];
      }

      // Update surname.
      if (!empty($event['event']['user']['nachname'])) {
        watchdog('pbb_openid_rpc', 'Updating "@uid" user surname from "@old_name" to "@new_name"', [
          '@uid' => $account->uid,
          '@old_name' => $account->field_user_surname[LANGUAGE_NONE][0]['value'],
          '@new_name' => $event['event']['user']['nachname'],
        ]);
        $account->field_user_surname[LANGUAGE_NONE][0]['value'] = $event['event']['user']['nachname'];
      }

      // Update email.
      if (!empty($event['event']['user']['email'])) {
        $account->mail = $event['event']['user']['email'];
      }

      user_save($account);
    }
    catch (Exception $e) {
      watchdog_exception('pbb_openid_rpc', $e);
    }

    if (empty($e)) {
      watchdog('pbb_openid_rpc', 'User "@uid" updated', ['@uid' => $account->uid]);

      // Remove remote rpc notification event.
      pbb_openid_rpc_delete_event($event, $tokens, $openid_settings);
    }
  }
}

/**
 * Deletes event on authorization server.
 */
function pbb_openid_rpc_delete_event($event, $tokens, $openid_settings) {
  $response = pbb_openid_rpc_query($tokens, $openid_settings, 'remove_events', [$event['id']]);
  watchdog('pbb_openid_rpc', 'Removing rpc notification response:<br /><pre>@data</pre>', [
    '@data' => var_export($response, TRUE),
  ]);
}

/**
 * Returns updated users from authorization server.
 */
function pbb_openid_rpc_get_events($tokens, $openid_settings) {
  $response = pbb_openid_rpc_query($tokens, $openid_settings, 'get_events', []);
  if (!isset($response->error) && $response->code == 200) {
    $data = drupal_json_decode($response->data);
    if (isset($data['result'])) {
      return $data['result'];
    }
  }
  else {
    pbb_openid_connect_log_request_error(__FUNCTION__, $response);
  }

  return FALSE;
}

/**
 * Retrieves rpc authorization tokens.
 */
function pbb_openid_rpc_retrieve_tokens($openid_settings) {
  $post_data = [
    'client_id' => $openid_settings['client_id'],
    'client_secret' => $openid_settings['client_secret'],
    'grant_type' => 'client_credentials',
    'scope' => 'account.rpc',
  ];
  $request_options = [
    'method' => 'POST',
    'data' => json_encode($post_data),
    'timeout' => 15,
    'headers' => ['Content-Type' => 'application/json'],
  ];
  $path = $openid_settings['auth_server'] . $openid_settings['endpoints']['token'];

  watchdog('pbb_openid_rpc', 'openid_settings:<br /><pre>@openid_settings</pre><br />post_data:<br /><pre>@post_data</pre><br />request_options:<br /><pre>@request_options</pre><br />path:<br /><pre>@path</pre>', [
    '@openid_settings' => var_export($openid_settings, TRUE),
    '@post_data' => var_export($post_data, TRUE),
    '@request_options' => var_export($request_options, TRUE),
    '@path' => var_export($path, TRUE),
  ]);

  $response = drupal_http_request($path, $request_options);
  if (!isset($response->error) && $response->code == 200) {
    $response_data = drupal_json_decode($response->data);
    watchdog('pbb_openid_rpc', 'Retrieve tokens response data:<br /><pre>@data</pre>', [
      '@data' => var_export($response_data, TRUE),
    ]);

    $tokens = [
      'access_token' => $response_data['access_token'],
      'expire' => REQUEST_TIME + $response_data['expires_in'],
    ];
    // Save received token and expire time.
    variable_set('pbb_openid_rpc_tokens', serialize($tokens));

    return $tokens;
  }
  else {
    pbb_openid_connect_log_request_error(__FUNCTION__, $response);
    return FALSE;
  }
}

/**
 * RPC query to OVAS server.
 */
function pbb_openid_rpc_query($tokens, $openid_settings, $method, $params) {
  $post_data = [
    'jsonrpc' => '2.0',
    'method' => $method,
    'params' => $params,
    'id' => 1,
  ];
  $request_options = [
    'method' => 'POST',
    'data' => json_encode($post_data),
    'timeout' => 15,
    'headers' => [
      'Content-Type' => 'application/json',
      'Authorization' => 'Bearer ' . $tokens['access_token'],
    ],
  ];
  $path = $openid_settings['auth_server'] . $openid_settings['endpoints']['rpc'];

  watchdog('pbb_openid_rpc', t('Retrieve user info options: <br />Path - @path<br />Options:<br /><pre>@opts</pre>'), [
    '@path' => $path,
    '@opts' => var_export($request_options, TRUE),
  ]);

  return drupal_http_request($path, $request_options);
}

/**
 * Returns token saved in database given by OVAS server
 *
 * or requests new token.
 */
function pbb_openid_rpc_token($openid_settings) {
  $tokens = variable_get('pbb_openid_rpc_tokens', FALSE);
  $tokens = unserialize($tokens);
  if (!$tokens || (isset($tokens['expire']) && time() > $tokens['expire'])) {
    // Get authorization token.
    for ($i = 0; $i < 3; $i++) {
      $tokens = pbb_openid_rpc_retrieve_tokens($openid_settings);
      if ($tokens) {
        break;
      }
    }

    if ($tokens) {
      watchdog('pbb_openid_rpc', t('Tokens received:<br /><pre>@tokens</pre>'), [
        '@tokens' => var_export($tokens, TRUE),
      ]);

      return $tokens;
    }
  }

  if ($tokens) {
    watchdog('pbb_openid_rpc', t('Tokens in DB:<br /><pre>@tokens</pre>'), [
      '@tokens' => var_export($tokens, TRUE),
    ]);

    return $tokens;
  }

  // No token received.
  watchdog('pbb_openid_rpc', t('No tokens received or saved'), [], WATCHDOG_ERROR);

  return FALSE;
}
