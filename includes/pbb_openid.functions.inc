<?php

/**
 * @file
 * PBB OpenID additional functions.
 */

/**
 * Save the current path in the session, for redirecting after authorization.
 */
function pbb_openid_connect_save_destination() {
  $destination = drupal_get_destination();
  $destination = $destination['destination'] == 'user/login' ? 'user' : $destination['destination'];

  // The destination could contain query parameters. Ensure that they are
  // preserved.
  $parsed = drupal_parse_url($destination);
  $_SESSION['openid_connect_destination'] = [
    $parsed['path'],
    ['query' => $parsed['query']],
  ];
}

/**
 * Returns authorization server settings.
 */
function pbb_openid_get_connect_settings() {
  $output = FALSE;

  $settings = &drupal_static(__FUNCTION__);
  if (empty($settings)) {
    if ($cache = cache_get('pbb_openid_settings_data')) {
      $settings = $cache->data;
    }
    else {
      $settings = [
        'auth_server' => variable_get('pbb_openid_auth_server'),
        'client_id' => variable_get('pbb_openid_client_id'),
        'client_secret' => variable_get('pbb_openid_client_secret'),
        'endpoints' => [
          'login' => variable_get('pbb_openid_endpoint_login'),
          'logout' => variable_get('pbb_openid_endpoint_logout'),
          'token' => variable_get('pbb_openid_endpoint_token'),
          'userinfo' => variable_get('pbb_openid_endpoint_userinfo'),
          'rpc' => variable_get('pbb_openid_endpoint_rpc'),
        ],
      ];
      cache_set('pbb_openid_settings_data', $settings, 'cache', time() + (60*60*24));
    }
  }

  if (!empty($settings['auth_server']) && !empty($settings['client_id']) && !empty($settings['client_secret']) &&
    !empty($settings['endpoints']['login']) && !empty($settings['endpoints']['logout']) &&
    !empty($settings['endpoints']['token']) && !empty($settings['endpoints']['userinfo'])) {

    $output = $settings;
  }

  return $output;
}

/**
 * Creates a state token and stores it in the session for later validation.
 *
 * @return string
 *   A state token that later can be validated to prevent request forgery.
 */
function pbb_openid_connect_create_state_token($byte_count = 32) {
  return drupal_random_key($byte_count);
}

/**
 * Saves user login state token.
 */
function pbb_openid_save_login_state_token_ajax() {
  pbb_openid_save_user_data($_POST['user_state_token']);
  drupal_exit();
}

/**
 * Saves user data.
 */
function pbb_openid_save_user_data($data) {
  try {
    db_merge('pbb_openid_login_user_data')
      ->key(['ip' => ip_address()])
      ->fields([
        'token' => $data,
      ])
      ->execute();
  }
  catch (Exception $e) {
    watchdog_exception('pbb_openid', $e);
    drupal_set_message($e->getCode() . ': ' . $e->getMessage(), 'error');
  }
}

/**
 * Returns user data.
 */
function pbb_openid_get_user_data() {
  $token = '';
  try {
    $token = db_select('pbb_openid_login_user_data', 'od')
      ->fields('od', ['token'])
      ->condition('ip', ip_address())
      ->execute()->fetchField();
  }
  catch (Exception $e) {
    watchdog_exception('pbb_openid', $e);
    drupal_set_message($e->getCode() . ': ' . $e->getMessage(), 'error');
  }

  return $token;
}

/**
 * Access callback: Redirect page.
 */
function pbb_openid_connect_redirect_access() {
  // Confirm anti-forgery state token. This round-trip verification helps to
  // ensure that the user, not a malicious script, is making the request.
  if (!empty($_GET['state'])
//    && pbb_openid_connect_confirm_state_token($_GET['state'])
  ) {
    watchdog('pbb_openid', 'Authorization access confirmed');
    return TRUE;
  }
  else {
    watchdog('pbb_openid', 'Authorization failed: empty "state" parameter or wrong token', [], WATCHDOG_ERROR);
    return FALSE;
  }
}

/**
 * Access callback: OpenID Login Initiation Endpoint.
 */
function pbb_openid_3d_login_access() {
  if (!empty($_GET['iss']) && $_GET['iss'] == 'https://wgr.de') {
    return TRUE;
  }
  return FALSE;
}

/**
 * Confirms anti-forgery state token.
 *
 * @param string $state_token
 *   The state token that is used for validation.
 *
 * @return bool
 *   Whether the state token matches the previously created one that is stored
 *   in the session.
 */
function pbb_openid_connect_confirm_state_token($state_token) {
  $state = pbb_openid_get_user_data();
  watchdog('pbb_openid', 'Authorization:<br  />Came token: @came_token<br />Saved token: @saved_token', [
    '@came_token' => $state_token,
    '@saved_token' => $state,
  ]);
  return !empty($state) && $state_token == $state;
}

/**
 * Retrieves user authorization tokens.
 */
function pbb_openid_retrieve_tokens($authorization_code) {
  global $language;
  $openid_settings = pbb_openid_get_connect_settings();
  // Exchange `code` for access token and ID token.
  $redirect_uri = url(PBB_OPENID_CONNECT_REDIRECT_PATH, array('absolute' => TRUE));
  if (!empty($language->language)) {
    $redirect_uri = str_replace('/' . $language->language . '/' . PBB_OPENID_CONNECT_REDIRECT_PATH, '/' . PBB_OPENID_CONNECT_REDIRECT_PATH, $redirect_uri);
  }
  $post_data = array(
    'code' => $authorization_code,
    'client_id' => $openid_settings['client_id'],
    'client_secret' => $openid_settings['client_secret'],
    'redirect_uri' => $redirect_uri,
    'grant_type' => 'authorization_code',
  );
  $request_options = array(
    'method' => 'POST',
    'data' => drupal_http_build_query($post_data),
    'timeout' => 15,
    'headers' => array('Content-Type' => 'application/x-www-form-urlencoded'),
  );
  $path = $openid_settings['auth_server'] . $openid_settings['endpoints']['token'];

  watchdog('pbb_openid', 'openid_settings:<br /><pre>@openid_settings</pre><br />redirect_uri:<br /><pre>@redirect_uri</pre><br />post_data:<br /><pre>@post_data</pre><br />request_options:<br /><pre>@request_options</pre><br />path:<br /><pre>@path</pre>', [
    '@openid_settings' => var_export($openid_settings, TRUE),
    '@redirect_uri' => var_export($redirect_uri, TRUE),
    '@post_data' => var_export($post_data, TRUE),
    '@request_options' => var_export($request_options, TRUE),
    '@path' => var_export($path, TRUE),
  ]);

  $response = drupal_http_request($path, $request_options);
  if (!isset($response->error) && $response->code == 200) {
    $response_data = drupal_json_decode($response->data);
    watchdog('pbb_openid', 'Retrieve tokens response data:<br /><pre>@data</pre>', [
      '@data' => var_export($response_data, TRUE),
    ]);

    $tokens = array(
      'id_token' => $response_data['id_token'],
      'access_token' => $response_data['access_token'],
    );
    if (array_key_exists('expires_in', $response_data)) {
      $tokens['expire'] = REQUEST_TIME + $response_data['expires_in'];
    }
    if (array_key_exists('refresh_token', $response_data)) {
      $tokens['refresh_token'] = $response_data['refresh_token'];
    }
    return $tokens;
  }
  else {
    pbb_openid_connect_log_request_error(__FUNCTION__, $response);
    return FALSE;
  }
}

/**
 * Returns remote authorization server url.
 */
function pbb_openid_get_auth_server_login_url($arguments = NULL, $save_token = FALSE, $public_login = NULL, $ext_learn_id = NULL) {
  $output = FALSE;

  $openid_settings = pbb_openid_get_connect_settings();
  if ($openid_settings) {
    unset($_GET['destination']);

    $token = pbb_openid_connect_create_state_token();

    $host = $_SERVER["HTTP_HOST"];
    if ($public_login) {
      // In case of public redirect.
      if (strpos($_SERVER["HTTP_HOST"], '-pv.') !== FALSE) {
        $host = str_replace('-pv.', '.', $_SERVER["HTTP_HOST"]);
      }
      else {
        $host = str_replace('pv.', '', $_SERVER["HTTP_HOST"]);
      }

      $token = pbb_openid_connect_create_state_token(14);

      $destination = '';
      if (!empty($_COOKIE['pbb_openid_destination'])) {
        $destination = $_COOKIE["pbb_openid_destination"];

        unset($_COOKIE['pbb_openid_destination']);
        setcookie('pbb_openid_destination', '', time() - 3600);
      }

      $token = $ext_learn_id ? $token . '-ext_learning-' . $ext_learn_id : $token . 'georg_public_login' . $destination;
    }

    if ($save_token) {
      pbb_openid_save_user_data($token);
    }

    $args = [
      'scope' => 'openid',
      'response_type' => 'code',
      'client_id' => $openid_settings['client_id'],
      'redirect_uri' => url($_SERVER["REQUEST_SCHEME"] . '://' . $host . '/' . PBB_OPENID_CONNECT_REDIRECT_PATH, [
        'absolute' => TRUE,
        'external' => TRUE,
      ]),
      'state' => $token,
    ];

    if (!empty($arguments['login_hint'])) {
      $args['login_hint'] = $arguments['login_hint'];
    }

    $path = $openid_settings['auth_server'] . $openid_settings['endpoints']['login'];
    $args = http_build_query($args, NULL, '&', PHP_QUERY_RFC3986);
    $url = $path . '?' . $args;

    $output = $url;
  }

  return $output;
}

/**
 * Returns remote authorization server url.
 */
function pbb_openid_get_auth_server_logout_url() {
  $output = FALSE;

  $openid_settings = pbb_openid_get_connect_settings();
  if ($openid_settings) {
    global $language;
    $args = [];
    $id_token_hint = '';
    if (isset($_SESSION['openid_connect_id_token'])) {
      $id_token_hint = $_SESSION['openid_connect_id_token'];
    }

    if (!empty($id_token_hint)) {
      $args['id_token_hint'] = $id_token_hint;
    }

    $redirect_uri = url('/user/logout', ['absolute' => TRUE]);
    if (!empty($language->language)) {
      $redirect_uri = str_replace('/' . $language->language . '/user/logout', '/user/logout', $redirect_uri);
    }
    $args['post_logout_redirect_uri'] = $redirect_uri;

    $path = $openid_settings['auth_server'] . $openid_settings['endpoints']['logout'];
    $args = http_build_query($args, NULL, '&', PHP_QUERY_RFC3986);
    $output = $path . '?' . $args;
  }

  return $output;
}

/**
 * Adds iframe parameters.
 */
function pbb_openid_set_iframe_params($mode, $show = FALSE) {
  global $user;
  if ($mode == 'login') {
    $ref = pbb_openid_get_auth_server_login_url();
    drupal_add_js([
      'pbbOpenID' => [
        'ref' => $ref,
        'show' => $show,
      ],
    ], 'setting');
  }
  elseif ($mode == 'logout') {
    $ref = pbb_openid_get_auth_server_logout_url();
    $params = [
      'pbbOpenID' => [
        'ref' => $ref,
        'show' => $show,
      ],
    ];

    if (isset($_SESSION['sso_login_' . $user->uid])) {
      $params['pbbOpenID']['sso_login'] = TRUE;
    }

    drupal_add_js($params, 'setting');
  }
}

/**
 * Complete the authorization after tokens have been retrieved.
 *
 * @return bool
 *   TRUE on success, FALSE on failure.
 */
function pbb_openid_connect_complete_authorization($tokens, $destination, $is_3d_login = FALSE) {
  watchdog('pbb_openid', 'Authorization start: @time', ['@time' => time()]);

  if (user_is_logged_in()) {
    if (pbb_openid_user_is_exam()) {
      drupal_goto('exams');
    }
    else {
      drupal_goto('homebox');
    }
  }

  $user_data = pbb_decode_id_token($tokens['id_token']);
  $userinfo = pbb_openid_retrieve_user_info($tokens['access_token']);

  if (empty($userinfo['email'])) {
    $message = t('No e-mail address provided');
    watchdog('pbb_openid', $message, [], WATCHDOG_ERROR);

    return $message;
  }

  if (!empty($_GET['state']) && strpos($_GET['state'], '-ext_learning-') !== FALSE) {
    [$token, $ext_learn_id] = explode('-ext_learning-', $_GET['state']);
    // LRS settings.
    $lrs_endpoint = variable_get('opigno_tincan_api_endpoint', '');
    $lrs_username = variable_get('opigno_tincan_api_username', '');
    $lrs_password = variable_get('opigno_tincan_api_password', '');

    // Get external learning content data for Storyline/Mixed course type.
    $query = db_select(PBB_COURSE_STORYLINE_PROPERTIES_TABLE, 'sp');
    $query->fields('sp', ['extracted_package_dir', 'type']);
    $query->condition('extracted_package_dir', '%' . db_like($ext_learn_id) . '%', 'LIKE');
    $ext_learn_data = $query->execute()->fetchAssoc();

    if ($ext_learn_data) {
      // External link content is a Storyline/Mixed course type.
      $ext_learn_data['course_type'] = 'storyline';
    }
    else {
      // Get external learning content data for IdeaTEAM course type.
      $course_params = pbb_xapi_importer_get_course_params('course_id', $ext_learn_id);
      if ($course_params) {
        // External link content is an IdeaTEAM course type.
        $ext_learn_data = [
          'course_type' => 'idea',
          'type' => 'idea',
          'extracted_package_dir' => $course_params['extracted_package_dir'],
        ];
      }
    }

    if (empty($lrs_endpoint) || empty($lrs_username) || empty($lrs_password)) {
      drupal_set_message(t('The module Opigno TinCan API is not configured. Go to !url', ['!url' => l(t('the settings page.'), 'admin/opigno/system/tincan')]));

      if (isset($_COOKIE['dt984568036903875'])) {
        unset($_COOKIE['dt984568036903875']);
        setcookie('dt984568036903875', '', time() - 3600);
      }

      return '';
    }
    elseif (empty($ext_learn_data['extracted_package_dir'])) {
      // No learning content extracted directory found.
      drupal_set_message(t('Learning content not found.'));

      if (isset($_COOKIE['dt984568036903875'])) {
        unset($_COOKIE['dt984568036903875']);
        setcookie('dt984568036903875', '', time() - 3600);
      }

      return '';
    }
    else {
      // If connected to the LRS and learning content extracted directory exists,
      // create the URI parameters.
      $filename = $ext_learn_data['type'] == 'storyline' ? '/story.html' : '/index.html';
      $filedir = $ext_learn_data['course_type'] == 'storyline' ?
        OpignoTincanQuestionTypeQuestion::PATH_PUBLIC_EXTRACTED_PACKAGE_FOLDER : PBB_XAPI_IMPORTER_PACKAGE_DIR_EXTRACTED . '/';
      $query_params = $ext_learn_data['type'] == 'avallain' ? '?a5_store=false&a5_restore=false' : '';
      $url = file_create_url($filedir . $ext_learn_data['extracted_package_dir'] . $filename) . $query_params;
      setcookie('dt984568036903875', time(), strtotime('+ 6 hours'), '/');

      drupal_goto($url);
    }

    return '';
  }

  $sub = pbb_openid_connect_extract_sub($user_data, $userinfo);
  $sub = str_replace(':', '-', $sub);
  if (empty($sub)) {
    $message = t('No "sub" found');
    watchdog('pbb_openid', $message, [], WATCHDOG_ERROR);

    return $message;
  }

  if (empty($userinfo['lizenzen']) || !pbb_openid_is_valid_license($userinfo['lizenzen'])) {
    if (empty($userinfo['lizenzen'])) {
      $message = t('Empty user license');
      watchdog('pbb_openid', $message, [], WATCHDOG_ERROR);
    }
    elseif (!pbb_openid_is_valid_license($userinfo['lizenzen'])) {
      $message = t('All user licenses expired');
      watchdog('pbb_openid', $message, [], WATCHDOG_ERROR);
    }

    $message = variable_get('pbb_openid_messages_license', t('License not valid'));
    return $message;
  }

  $account = pbb_openid_connect_user_load_by_sub($sub);
  if ($account) {
    $account_is_new = FALSE;
  }
  else {
    // Check whether the e-mail address is valid.
    if (!filter_var($userinfo['email'], FILTER_VALIDATE_EMAIL)) {
      $message = t('The e-mail address %mail is not valid.');
      drupal_set_message($message, 'error');

      return $message;
    }
    // Check whether there is an e-mail address conflict.
    if (user_load_by_mail($userinfo['email'])) {
      $message = t('Account-Update: Falls Sie gerade Ihre Daten geändert haben, loggen Sie sich bitte in wenigen Minuten erneut ein.');
      drupal_set_message($message, 'error');

      return $message;
    }

    // Create a new account.
    $account = pbb_openid_connect_create_user($sub, $userinfo);

    // Get sso user roles from license.
    $roles = pbb_openid_get_sso_user_roles($userinfo);
    // Set new user roles.
    if (!empty($roles)) {
      $roles_map = [
        'ausbilder' => 'instructor',
        'azubi' => 'trainee',
      ];

      foreach ($roles as $role) {
        if ($role = user_role_load_by_name($roles_map[$role])) {
          user_multiple_role_edit([$account->uid], 'add_role', $role->rid);
        }
      }
    }

    // Reload $account in case it has been altered in a user hook elsewhere.
    $account = user_load($account->uid);
    $account_is_new = TRUE;

    if (variable_get('pbb_openid_notifications_set', 0)) {
      // Set new user notification mail params.
      global $base_url, $base_path;
      $user_full_name = pbb_company_get_member_full_name($account);
      $message = variable_get('pbb_openid_add_user');
      $message = str_replace(
        [
          '[user_full_name]',
          '[user]',
          '[password]',
          '[website]',
          '[user_edit_path]',
        ],
        [
          $user_full_name,
          $account->name,
          $_SESSION['openid_new_user_params']['pass'],
          $base_url,
          $base_url . $base_path . 'user/' . $account->uid . '/edit',
        ],
        $message);

      $params = [
        'message' => $message,
      ];
      $to = $account->mail;
      $from = variable_get('site_mail');
      // Send new user notification mail.
      drupal_mail('pbb_openid', 'pbb_openid_user_created', $to, language_default(), $params, $from);
    }
  }

  if (field_info_field('field_company_id') && in_array('instructor', $account->roles)) {
    pbb_openid_set_company($userinfo, $account);
  }

  if ($account) {
    // Clear user memberships cache.
    cache_clear_all("field:user:$account->uid", 'cache_field');

    if (!$account_is_new) {
      // Update roles for existing user.
      pbb_openid_set_user_roles($account, $userinfo);
    }

    pbb_openid_set_user_licenses($account, $userinfo['lizenzen']);

    pbb_openid_set_user_company($account, $userinfo);

    pbb_openid_update_invitations($account->mail);

    pbb_openid_set_user_trainings($account);

    pbb_openid_connect_login_user($account);

    module_invoke_all('openid_post_authorize', $tokens, $account, $userinfo, $account_is_new);

    if (user_is_logged_in()) {
      global $user;
      // Set user sso login params.
      $_SESSION['sso_login_' . $account->uid] = 'sso_login';

      // If user has a BiBox license.
      $has_bibox = FALSE;
      if (!pbb_openid_user_is_exam()) {
        foreach ($userinfo['lizenzen'] as $license) {
          if ($license["anwendung_id"] == 9) {
            // User has BiBox license.
            $has_bibox = TRUE;
            break;
          }
        }
      }

      $bibox_users = variable_get('bibox_users', []);
      if ($has_bibox) {
        if (array_search($user->uid, $bibox_users) === FALSE) {
          $bibox_users[] = $user->uid;
          variable_set('bibox_users', $bibox_users);
        }
      }
      else {
        $key = array_search($user->uid, $bibox_users);
        if ($key !== FALSE) {
          unset($bibox_users[$key]);
          variable_set('bibox_users', $bibox_users);
        }
      }
    }
  }

  watchdog('pbb_openid', 'Authorization end: @time', ['@time' => time()]);

  return TRUE;
}

/**
 * Adds user to company group.
 */
function pbb_openid_set_user_company($account, $userinfo) {
  $school = reset($userinfo['schulen']);
  if ($school === FALSE) {
    return;
  }

  $company_id = !empty($school['id']) ? $school['id'] : NULL;

  if ($company_id) {
    // Get companies id/nid array.
    $query = db_select('field_data_field_company_id', 'ci')
      ->fields('ci', ['field_company_id_value', 'entity_id']);
    $result = $query->execute()->fetchAllKeyed(0, 1);
    if ($result && array_key_exists($company_id, $result)) {
      // Add company group user membership.
      og_group('node', $result[$company_id], array('entity' => $account->uid));
    }
  }
}

/**
 * Create/update company group.
 */
function pbb_openid_set_company($userinfo, $account) {
  $school = reset($userinfo['schulen']);
  if ($school === FALSE) {
    return;
  }

  $company = !empty($school['name']) ? $school['name'] : NULL;
  $company_id = !empty($school['id']) ? $school['id'] : NULL;

  if ($company && $company_id) {
    // Get companies id/nid array.
    $query = db_select('field_data_field_company_id', 'ci')
      ->fields('ci', ['field_company_id_value', 'entity_id']);
    $result = $query->execute()->fetchAllKeyed(0, 1);
    if ($result && array_key_exists($company_id, $result)) {
      // If company id exists update company title if necessary.
      $node = node_load($result[$company_id]);
      if ($node->title != $company) {
        $node->title = $company;
        node_save($node);
      }
    }
    else {
      // Create new company node.
      $node = entity_create('node', array('type' => 'company'));
      $node->uid = !empty($account->uid) ? $account->uid : 1;
      $node_wrapper = entity_metadata_wrapper('node', $node);
      $node_wrapper->title = $company;
      $node_wrapper->field_company_id = $company_id;
      $node_wrapper->save();

      // Remove 'Admin PBB' membership.
      $gid = $node_wrapper->getIdentifier();
      og_ungroup('node', $gid, 'user', 1);
    }
  }
}

/**
 * Decodes token.
 */
function pbb_decode_id_token($id_token) {
  [$headerb64, $claims64, $signatureb64] = explode('.', $id_token);
  $claims64 = str_replace(array('-', '_'), array('+', '/'), $claims64);
  $claims64 = base64_decode($claims64);
  return drupal_json_decode($claims64);
}

/**
 * Returns response user info.
 */
function pbb_openid_retrieve_user_info($access_token) {
  $request_options = array(
    'headers' => array(
      'Authorization' => 'Bearer ' . $access_token,
    ),
  );
  $openid_settings = pbb_openid_get_connect_settings();
  $path = $openid_settings['auth_server'] . $openid_settings['endpoints']['userinfo'];

  watchdog('pbb_openid', 'Retrieve user info options: <br />Path - @path<br />Options:<br /><pre>@opts</pre>', [
    '@path' => $path,
    '@opts' => var_export($request_options, TRUE),
  ]);

  $response = drupal_http_request($path, $request_options);
  if (!isset($response->error) && $response->code == 200) {
    return drupal_json_decode($response->data);
  }

  pbb_openid_connect_log_request_error(__FUNCTION__, $response);

  return array();
}

/**
 * Logs an error occured during a request towards a login provider.
 */
function pbb_openid_connect_log_request_error($method, $response) {
  switch ($method) {
    case 'pbb_openid_retrieve_tokens':
      $message = t('Could not retrieve tokens');
      break;

    case 'pbb_openid_retrieve_user_info':
      $message = t('Could not retrieve user profile information');
      break;

    case 'pbb_openid_rpc_retrieve_tokens':
      $message = t('Could not retrieve RPC tokens');
      break;

    case 'pbb_openid_rpc_get_events':
      $message = t('Could not retrieve RPC events');
      break;

    default:
      return;
  }

  // Some error responses don't have a data key set.
  $details = '';
  if (!empty($response->data)) {
    $details = print_r(drupal_json_decode($response->data), TRUE);
  }
  $variables = array(
    '@message' => $message,
    '@error' => $response->error,
    '@code' => $response->code,
    '@details' => $details,
  );
  watchdog('pbb_openid', '@message (@code @error). Details: @details', $variables, WATCHDOG_ERROR);
}

/**
 * Get the 'sub' property from the user data and/or user claims.
 */
function pbb_openid_connect_extract_sub($user_data, $userinfo) {
  if (!isset($user_data['sub']) && !isset($userinfo['sub'])) {
    return FALSE;
  }
  elseif (!isset($user_data['sub'])) {
    return $userinfo['sub'];
  }
  elseif (isset($userinfo['sub']) && $user_data['sub'] != $userinfo['sub']) {
    return FALSE;
  }
  else {
    return $user_data['sub'];
  }
}

/**
 * Loads a user based on a sub-id and a login provider.
 */
function pbb_openid_connect_user_load_by_sub($sub) {
  $account = user_load_by_name('oidc_' . $sub);
  if ($account && is_object($account)) {
    return $account;
  }
  return FALSE;
}

/**
 * Logs in a user.
 *
 * @param object $account
 *   The user account.
 */
function pbb_openid_connect_login_user($account) {
  $form_state['uid'] = $account->uid;
  $form = array();

  user_login_submit($form, $form_state);
}

/**
 * Creates a user indicating sub-id and login provider.
 */
function pbb_openid_connect_create_user($sub, $userinfo) {
  $forename = $userinfo['vorname'];
  $surname = $userinfo['nachname'];

  if (empty($forename) && empty($surname)) {
    $surname = !empty($userinfo['account']) ? $userinfo['account'] : $userinfo['email'];
  }

  $edit = array(
    'name' => pbb_openid_connect_generate_username($sub, $userinfo),
    'pass' => user_password(),
    'mail' => $userinfo['email'],
    'init' => $userinfo['email'],
    'status' => 1,
    'field_user_forename' => [LANGUAGE_NONE => [['value' => $forename]]],
    'field_user_surname' => [LANGUAGE_NONE => [['value' => $surname]]],
  );

  $_SESSION['openid_new_user_params'] = $edit;

  return user_save(NULL, $edit);
}

/**
 * Generate a username for a new account.
 *
 * @return string
 *   A unique username.
 */
function pbb_openid_connect_generate_username($sub, $userinfo) {
  $name = 'oidc_' . $sub;
  $candidates = array('preferred_username', 'name');
  foreach ($candidates as $candidate) {
    if (!empty($userinfo[$candidate])) {
      $name = trim($userinfo[$candidate]);
      break;
    }
  }

  // Ensure there are no duplicates.
  for ($original = $name, $i = 1; pbb_openid_connect_username_exists($name); $i++) {
    $name = $original . '_' . $i;
  }

  return $name;
}

/**
 * Check if a user name already exists.
 *
 * @param string $name
 *   A name to test.
 *
 * @return bool
 *   TRUE if a user exists with the given name, FALSE otherwise.
 */
function pbb_openid_connect_username_exists($name) {
  return db_query('SELECT COUNT(*) FROM {users} WHERE name = :name', [
    ':name' => $name,
  ])->fetchField() > 0;
}

/**
 * Connect the current user's account to an external provider.
 *
 * @return bool
 *   TRUE on success, FALSE on failure.
 */
function pbb_openid_connect_connect_current_user($tokens) {
  global $user;
  if (!$user->uid) {
    throw new \RuntimeException('User not logged in');
  }

  $user_data = pbb_decode_id_token($tokens['id_token']);
  $userinfo = pbb_openid_retrieve_user_info($tokens['access_token']);

  if (empty($userinfo['email'])) {
    watchdog('openid_connect', 'No e-mail address provided', [], WATCHDOG_ERROR);

    return FALSE;
  }

  $sub = pbb_openid_connect_extract_sub($user_data, $userinfo);
  $sub = str_replace(':', '-', $sub);
  if (empty($sub)) {
    watchdog('openid_connect', 'No "sub" found', [], WATCHDOG_ERROR);

    return FALSE;
  }

  $account = pbb_openid_connect_user_load_by_sub($sub);
  if ($account && $account->uid !== $user->uid) {
    drupal_set_message(t('Another user is already connected to this account.'), 'error');

    return FALSE;
  }

  if (!$account) {
    $account = $user;
    pbb_openid_connect_connect_account($account, $sub);
  }

  module_invoke_all('openid_post_authorize', $tokens, $account, $userinfo, FALSE);

  return TRUE;
}

/**
 * Connect an external OpenID Connect account to a Drupal user account.
 */
function pbb_openid_connect_connect_account($account, $sub) {
  user_set_authmaps($account, array('pbb_openid_westermann' => $sub));
}

/**
 * Implements hook_mail().
 */
function pbb_openid_mail($key, &$message, $params) {
  switch ($key) {
    case 'pbb_openid_user_created':
      $message['subject'] = variable_get('site_name') . ' | ' . t('User creation notification');
      $message['body'][] = $params['message'];
      break;
  }
}

/**
 * Get sso user roles from license.
 */
function pbb_openid_get_sso_user_roles($userinfo) {
  $roles = [];
  if (!empty($userinfo['lizenzen'])) {
    foreach ($userinfo['lizenzen'] as $license) {
      if (!empty($license['param1'])) {
        foreach ($license['param1'] as $role) {
          if (array_search($role, $roles) === FALSE) {
            $roles[] = $role;
          }
        }
      }
    }
  }

  return $roles;
}

/**
 * Checks if valid user license exists.
 */
function pbb_openid_is_valid_license($licenses) {
  $valid = FALSE;
  foreach ($licenses as $license) {
    if (empty($license['gueltig_bis'])) {
      $valid = TRUE;
      break;
    }
    else {
      if (time() < strtotime($license['gueltig_bis'])) {
        $valid = TRUE;
        break;
      }
    }
  }
  return $valid;
}

/**
 * Saves/updates user licenses.
 */
function pbb_openid_set_user_licenses($account, $licenses) {
  $licenses_array = pbb_openid_get_sso_user_licenses_array($licenses, $account->uid);
  try {
    $wrapper = entity_metadata_wrapper('user', $account);
    $wrapper->field_user_license->set([]);
    if ($licenses_array) {
      $wrapper->field_user_license->set($licenses_array);
    }

    $wrapper->save();
  }
  catch (Exception $e) {
    watchdog_exception('pbb_openid', $e);
    drupal_set_message($e->getCode() . ': ' . $e->getMessage(), 'error');
  }
}

/**
 * Returns user licenses array.
 */
function pbb_openid_get_sso_user_licenses_array($licenses, $uid) {
  $licenses_array = [];
  $georg_exam_license = FALSE;
  $georg_license = FALSE;
  $trainings_map = pbb_openid_get_trainings_map();
  foreach ($licenses as $license) {
    if (!empty($license['content'])) {
      foreach ($license['content'] as $training) {
        if (!empty($license["anwendung_id"])) {
          if ($training != PBB_OPENID_MASTER_ID) {
            if ($license["anwendung_id"] == '9') {
              continue;
            }
            if ($license["anwendung_id"] == '12') {
              $test = 'full';
//            $test = (!empty($license['param2'][0]) && $license['param2'][0] == 'test') ? 'test' : 'full';
              $georg_license = TRUE;
              if (!in_array($training . '_' . $test, $licenses_array)) {
                $licenses_array[] = $training . '_' . $test;
              }
            }
            elseif ($license["anwendung_id"] == '22') {
              $georg_exam_license = TRUE;
              if (!in_array($training . '_exam', $licenses_array)) {
                $licenses_array[] = $training . '_exam';
              }
            }
          }
        }

        if ($training == PBB_OPENID_MASTER_ID) {
          // The user has MASTER license, set all the trainings for him.
          if ($trainings_map) {
            $suffix = $license["anwendung_id"] == '22' ? '_exam' : '_full';
            if ($license["anwendung_id"] == '22') {
              $georg_exam_license = TRUE;
              $georg_license = FALSE;
            }
            else {
              $georg_exam_license = FALSE;
              $georg_license = TRUE;
            }
            foreach ($trainings_map as $training_id) {
              if (!in_array($training_id . $suffix, $licenses_array)) {
                $licenses_array[] = $training_id . $suffix;
              }
            }
          }
        }
      }
    }
  }

  if ($georg_exam_license && !$georg_license) {
    $_SESSION['sso_user_is_exam_' . $uid] = TRUE;
  }

  return $licenses_array;
}

/**
 * Check if user has only exam licenses.
 *
 * @param int $uid
 *   User ID.
 *
 * @return bool
 *   TRUE is user has only exam licenses, FALSE otherwise.
 */
function pbb_openid_user_is_exam($uid = NULL) {
  if (!isset($uid)) {
    // Check current user.
    global $user;
    $uid = $user->uid;

    if (!empty($_SESSION['sso_user_is_exam_' . $uid])) {
      return TRUE;
    }
  }
  else {
    // Check user from db.
    try {
      $licenses = db_select('field_data_field_user_license', 'ul')
        ->fields('ul', ['field_user_license_value'])
        ->condition('entity_id', $uid)
        ->execute()->fetchCol();
    }
    catch (Exception $e) {
      watchdog_exception('pbb_openid', $e);
      drupal_set_message($e->getCode() . ': ' . $e->getMessage(), 'error');
    }

    if (!empty($licenses)) {
      $georg_exam_license = FALSE;
      $georg_license = FALSE;
      foreach ($licenses as $license) {
        if (strpos($license, '_full') !== FALSE) {
          $georg_license = TRUE;
        }
        if (strpos($license, '_exam') !== FALSE) {
          $georg_exam_license = TRUE;
        }
      }
      if ($georg_exam_license && !$georg_license) {
        return TRUE;
      }
    }
  }

  return FALSE;
}

/**
 * Updates user roles (instructor, trainee).
 */
function pbb_openid_set_user_roles($account, $userinfo) {
  // Roles array which should be proceed.
  $roles_map = [
    'ausbilder' => 'instructor',
    'azubi' => 'trainee',
  ];

  $sso_roles = pbb_openid_get_sso_user_roles($userinfo);
  $update = FALSE;
  $roles = $account->roles;
  if (!empty($sso_roles)) {
    foreach ($roles_map as $sso_role => $user_role) {
      if (in_array($sso_role, $sso_roles) && !in_array($user_role, $account->roles)) {
        // Add new role.
        if ($role = user_role_load_by_name($user_role)) {
          $roles = $roles + array($role->rid => $user_role);
          $update = TRUE;
        }
      }
      elseif (!in_array($sso_role, $sso_roles) && in_array($user_role, $account->roles)) {
        // Remove role.
        if ($role = user_role_load_by_name($user_role)) {
          $roles = array_diff($roles, array($role->rid => $user_role));
          $update = TRUE;
        }
      }
    }
  }
  else {
    foreach ($roles_map as $sso_role => $user_role) {
      // Remove all the roles.
      if ($role = user_role_load_by_name($user_role)) {
        $roles = array_diff($roles, array($role->rid => $user_role));
        $update = TRUE;
      }
    }
  }

  if ($update) {
    user_save($account, ['roles' => $roles]);
  }
}

/**
 * Set user trainings/courses.
 */
function pbb_openid_set_user_trainings($account) {
  $trainings_map = pbb_openid_get_trainings_map();

  if (!empty($trainings_map)) {
    $user_current_trainings = pbb_openid_get_user_current_trainings($account);
    if (!empty($account->field_user_license)) {
      $user_sso_trainings_ids = [];
      $licenses = field_get_items('user', $account, 'field_user_license');
      foreach ($licenses as $license) {
        [$training_id, $license_type] = explode('_', $license['value']);
        if ($nid = array_search($training_id, $trainings_map)) {
          $user_sso_trainings_ids[] = $nid;
        }
      }

      if (!empty($user_sso_trainings_ids)) {
        // Add user to trainings.
        foreach ($user_sso_trainings_ids as $gid) {
          if (!og_is_member('node', $gid, 'user', $account)) {
            // Add user to training.
            og_group('node', $gid, ['entity' => $account->uid]);
          }

          // If license type is full?
          $is_license_full = FALSE;
          $is_license_exam = FALSE;
          $training = node_load($gid);
          $license_code = $trainings_map[$training->nid];
          foreach ($licenses as $license) {
            if ($license['value'] == $license_code . '_full') {
              $is_license_full = TRUE;
              break;
            }
            if ($license['value'] == $license_code . '_exam') {
              $is_license_exam = TRUE;
            }
          }

          // Update user Training courses membership.
          pbb_openid_set_user_training_courses($account, $training, $is_license_full, $is_license_exam);
        }

        // Remove user from trainings.
        $user_current_trainings = pbb_openid_get_user_current_trainings($account);
        if (!empty($user_current_trainings)) {
          $user_remove_trainings = array_diff($user_current_trainings, $user_sso_trainings_ids);
          if (!empty($user_remove_trainings)) {
            foreach ($user_remove_trainings as $gid) {
              // Remove user from training.
              pbb_openid_remove_user_training($account, $gid);
            }
          }
        }
      }
    }
    elseif (!empty($user_current_trainings)) {
      // Remove user from all trainings.
      foreach ($user_current_trainings as $gid) {
        pbb_openid_remove_user_training($account, $gid);
      }
    }
  }

  // If instructor set teacher trainings.
  if (in_array('instructor', $account->roles)) {
    if ($nids = pbb_course_get_teacher_training_ids()) {
      $nodes = node_load_multiple($nids);
      foreach ($nodes as $node) {
        if (!og_is_member('node', $node->nid, 'user', $account)) {
          // Add user to training.
          og_group('node', $node->nid, ['entity' => $account->uid]);
        }
      }
    }
  }
}

/**
 * Returns user current trainings.
 */
function pbb_openid_get_user_current_trainings($account) {
  $user_groups = og_get_groups_by_user($account);

  $query = db_select('node', 'n')
    ->fields('n', ['nid'])
    ->condition('type', 'training');
  $all_trainings = $query->execute()->fetchCol();

  $user_current_trainings = array_intersect($all_trainings, $user_groups['node']);

  return $user_current_trainings;
}

/**
 * Returns Course of Training ids array.
 *
 * @return array
 *   Nids array.
 */
function pbb_openid_get_trainings_ids() {
  $query = db_select('node', 'n')
    ->fields('n', ['nid'])
    ->condition('type', 'training');
  $result = $query->execute()->fetchCol();

  return $result;
}

/**
 * Removes user from training and it's courses.
 */
function pbb_openid_remove_user_training($account, $gid) {
  $membership = og_get_membership('node', $gid, 'user', $account->uid);
  if ($membership) {
    $membership->delete();
  }
  // Remove user Training courses membership.
  $training = node_load($gid);
  pbb_openid_remove_user_training_courses($account, $training);
}

/**
 * Set user to courses.
 */
function pbb_openid_set_user_training_courses($account, $training, $is_license_full, $is_license_exam = FALSE) {
  $courses_ids = field_get_items('node', $training, 'field_courses');
  if (!empty($courses_ids)) {
    foreach ($courses_ids as $course_id) {
      $gid = $course_id['target_id'];
      $assign = FALSE;
      $node = node_load($gid);
      if ($node->nid) {
        // If Course exists.
        if ($is_license_full) {
          $assign = TRUE;
        }
        elseif ($is_license_exam) {
          $course_type = field_get_items('node', $node, 'opigno_course_type');
          if ($course_type && in_array($course_type[0]['value'], ['test', 'simulation'])) {
            $assign = TRUE;
          }
        }

        if ($assign && !og_is_member('node', $gid, 'user', $account)) {
          // Add user to course.
          og_group('node', $gid, ['entity' => $account->uid]);
        }

        if (!$assign && og_is_member('node', $gid, 'user', $account)) {
          // Remove user from course.
          $membership = og_get_membership('node', $gid, 'user', $account->uid);
          $membership->delete();
        }
      }
    }
  }
}

/**
 * Remove user from courses.
 */
function pbb_openid_remove_user_training_courses($account, $training) {
  $courses_ids = field_get_items('node', $training, 'field_courses');
  if (!empty($courses_ids)) {
    foreach ($courses_ids as $gid) {
      if (og_is_member('node', $gid["target_id"], 'user', $account)) {
        // Remove user from course.
        $membership = og_get_membership('node', $gid, 'user', $account->uid);
        $membership->delete();
      }
    }
  }
}

/**
 * Update training courses memberships.
 */
function pbb_openid_training_update_memberships() {
  if (!empty($_SESSION['training_update_membership'])) {
    $node = $_SESSION['training_update_membership']['node'];
    $old_courses = $_SESSION['training_update_membership']['old_courses'];
    $new_courses = $_SESSION['training_update_membership']['new_courses'];
    unset($_SESSION['training_update_membership']);

    $trainings_map = pbb_openid_get_trainings_map();

    if (!empty($trainings_map)) {
      // Update training memberships.
      $users = entity_load('user');
      foreach ($users as $account) {
        if (!empty($account->field_user_license)) {
          // If license type is full or exam?
          $licenses = field_get_items('user', $account, 'field_user_license');
          $is_license_full = FALSE;
          $is_license_exam = FALSE;
          $license_code = $trainings_map[$node->nid];
          foreach ($licenses as $license) {
            if ($license['value'] == $license_code . '_full') {
              $is_license_full = TRUE;
              break;
            }
            if ($license['value'] == $license_code . '_exam') {
              $is_license_exam = TRUE;
            }
          }

          // Update user Training courses membership.
          pbb_openid_set_user_training_courses($account, $node, $is_license_full, $is_license_exam);
        }

        // For removed courses remove memberships.
        $user_remove_course = array_diff($old_courses, $new_courses);
        if ($user_remove_course) {
          foreach ($user_remove_course as $gid) {
            if (og_is_member('node', $gid, 'user', $account)) {
              // Remove user from course.
              $membership = og_get_membership('node', $gid, 'user', $account->uid);
              $membership->delete();
            }
          }
        }
      }
    }
  }
}

/**
 * Returns Trainings code map.
 */
function pbb_openid_get_trainings_map() {
  $query = db_select('field_data_field_code', 'fc')
    ->fields('fc', ['entity_id', 'field_code_value'])
    ->condition('bundle', 'training');
  $result = $query->execute()->fetchAllKeyed(0, 1);

  return $result;
}

/**
 * Returns TRUE if user has right license.
 */
function pbb_openid_user_is_allow_training($uid, $nid) {
  $allow = FALSE;

  $query = db_select('field_data_field_code', 'fc')
    ->fields('fc', ['field_code_value'])
    ->condition('entity_id', $nid)
    ->condition('bundle', 'training');
  $result = $query->execute()->fetchField();

  if ($result) {
    $account = user_load($uid);
    if ($account && !empty($account->field_user_license)) {
      $licenses = field_get_items('user', $account, 'field_user_license');
      if ($licenses) {
        foreach ($licenses as $license) {
          if (strpos($license['value'], $result) !== FALSE) {
            $allow = TRUE;
            break;
          }
        }
      }
    }
  }

  return $allow;
}
