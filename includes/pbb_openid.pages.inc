<?php

/**
 * @file
 * Page callbacks for PBB OpenID.
 */

/**
 * OpenID Login Initiation Endpoint callback.
 */
function pbb_openid_3d_login_redirect_page() {
  if (user_is_logged_in()) {
    // Logout current user.
    module_load_include('pages.inc', 'user');
    user_logout_current_user();
  }

  // Redirect to sso-server.
  $args = [];
  if (!empty($_GET['login_hint'])) {
    $args['login_hint'] = $_GET['login_hint'];
  }

  $url = pbb_openid_get_auth_server_login_url($args, TRUE);
  $destination = !empty($_GET['target_link_uri']) ? $_GET['target_link_uri'] : 'homebox';

  setcookie('pbb_openid_destination', $destination);
  setcookie('pbb_openid_3d_login', TRUE);

  drupal_goto($url);
}

/**
 * External learning authentication redirect callback.
 */
function pbb_openid_ext_learn_redirect_page($ext_learn_id) {
  global  $user;

  if ($user->uid > 0) {
    // If user already logged in.
    drupal_set_title(t('Sie sind bereits in GEORG eingeloggt'));
    drupal_set_message(t('Bitte loggen Sie sich zunächst unter <a href="@link">@link</a> aus und starten diese Lerneinheit dann erneut.', ['@link' => 'https://app.georg.westermann.de/homebox']));
    return '';
  }
  // Url to sso-server.
  $url = pbb_openid_get_auth_server_login_url([], TRUE, TRUE, $ext_learn_id);
  drupal_goto($url);

  return '';
}

/**
 * OpenID login back redirect callback.
 */
function pbb_openid_connect_redirect_page() {
  watchdog('pbb_openid', 'Login start: @time', ['@time' => time()]);

  if (strpos($_SERVER["HTTP_HOST"], 'pv.') !== FALSE) {
    // Set public login redirect.
    $url = pbb_openid_get_auth_server_login_url([], TRUE, TRUE);

    return '';
  }

  $destination = 'homebox';

  $is_3d_login = FALSE;
  if (!empty($_COOKIE['pbb_openid_3d_login'])) {
    $is_3d_login = TRUE;
  }
  if (!empty($_SESSION['pbb_openid_destination'])) {
    $destination = $_SESSION['pbb_openid_destination'];
    unset($_SESSION['pbb_openid_destination']);
  }

  unset($_COOKIE['pbb_openid_3d_login']);
  setcookie('pbb_openid_3d_login', '', time() - 3600);

  // Get parameters from the session, and then clean up.
  $parameters = array(
    'destination' => $destination,
    'op' => 'login',
    'connect_uid' => NULL,
  );
  foreach ($parameters as $key => $default) {
    if (isset($_SESSION['openid_connect_' . $key])) {
      $parameters[$key] = $_SESSION['openid_connect_' . $key];
      unset($_SESSION['openid_connect_' . $key]);
    }
  }

  if (!isset($_GET['error']) && !isset($_GET['code'])) {
    // In case we don't have an error, but the client could not be loaded or
    // there is no state token specified, the URI is probably being visited
    // outside of the login flow.
    // return MENU_NOT_FOUND.
    watchdog('pbb_openid', 'Authorization failed: no code parameter', [], WATCHDOG_ERROR);
  }

  if (isset($_GET['error'])) {
    if ($_GET['error'] == 'access_denied') {
      watchdog('pbb_openid', 'Authorization failed: access denied', [], WATCHDOG_ERROR);
    }
    else {
      // Any other error should be logged. E.g. invalid scope.
      $variables = array(
        '@error' => $_GET['error'],
        '@details' => isset($_GET['error_description']) ? $_GET['error_description'] : t('None'),
      );
      watchdog('pbb_openid', 'Authorization failed: @error. Details: @details', $variables, WATCHDOG_ERROR);
    }
  }
  else {
    watchdog('pbb_openid', 'GET params:<br /><pre>@params</pre>', [
      '@params' => var_export($_GET, TRUE),
    ]);

    // Process the login or connect operations.
    $tokens = pbb_openid_retrieve_tokens($_GET['code']);

    watchdog('pbb_openid', 'Tokens:<br /><pre>@tokens</pre>', [
      '@tokens' => var_export($tokens, TRUE),
    ]);
    if ($tokens) {
      $_SESSION['openid_connect_id_token'] = $tokens['id_token'];
      if ($parameters['op'] === 'login') {
        $response = pbb_openid_connect_complete_authorization($tokens, $destination, $is_3d_login);
        if ($response && $response !== TRUE) {
          $_SESSION['sso_login_error'] = $response;
          watchdog('pbb_openid', 'Login error: @time', ['@time' => time()]);
          $url = pbb_openid_get_auth_server_logout_url();
          header('Location: ' . url($url, array('absolute' => TRUE)));
          drupal_exit();
        }
        elseif ($is_3d_login) {
          if (pbb_openid_user_is_exam()) {
            // If current user is exam user.
            $destination = 'exams';
          }

          if (!empty($_COOKIE['pbb_openid_destination'])) {
            $destination = $_COOKIE['pbb_openid_destination'];

            unset($_COOKIE['pbb_openid_destination']);
            setcookie('pbb_openid_destination', '', time() - 3600);
          }

          watchdog('pbb_openid', 'Login 3d-party: @time', ['@time' => time()]);
          pbb_openid_set_current_training();
          drupal_goto($destination, ['absolute' => TRUE]);
        }
      }
      elseif ($parameters['op'] === 'connect' && $parameters['connect_uid'] === $GLOBALS['user']->uid) {
        $response = pbb_openid_connect_connect_current_user($tokens);
        if ($response) {
          drupal_set_message(t('Account successfully connected by OpenID.'));
        }
        else {
          drupal_set_message(t('Connecting by OpenID could not be completed due to an error.'), 'error');
        }
      }
    }
  }

  watchdog('pbb_openid', 'Login end: @time', ['@time' => time()]);

  if (strpos($_GET['state'], 'georg_public_login') !== FALSE) {
    if (pbb_openid_user_is_exam()) {
      pbb_openid_set_current_training();
      drupal_goto('exams');
    }
    else {
      $path = 'homebox';

      $state_parts = explode('georg_public_login', $_GET['state']);
      if (!empty($state_parts[1])) {
        $path = $state_parts[1];
      }

      pbb_openid_set_current_training();
      drupal_goto($path);
    }
  }

  if (user_is_logged_in()) {
    if (pbb_openid_user_is_exam()) {
      pbb_openid_set_current_training();
      drupal_goto('exams');
    }
    else {
      pbb_openid_set_current_training();
      drupal_goto($destination);
    }
  }

  return '';
}

/**
 * Sets current user actual training first time on user login.
 */
function pbb_openid_set_current_training() {
  global $user;
  $options = [];

  $trainings = _pbb_course_get_user_trainings($user);
  if ($trainings) {
    foreach ($trainings as $node) {
      $options[$node->nid] = $node->title;
    };
    asort($options);
  }

  // Set actual training id.
  $keys = array_keys($options);
  $training_id = reset($keys);
  $_SESSION['user_training_' . $user->uid] = $training_id;

  // Save user current training data.
  $_SESSION['user_training_data_' . $user->uid] = [
    'title' => $options[$training_id],
    'nid' => $training_id,
  ];
}

/**
 * OpenID denied page callback.
 */
function pbb_openid_denied_page() {
  return '';
}
