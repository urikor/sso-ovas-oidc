(function ($, Drupal) {
  Drupal.behaviors.pbbOpenID = {
    attach: function (context, settings) {
      var $loginBox = $('body').find('#loginbox');
      var $logOutButton = $('.logout-link');

      if ($loginBox.length) {
        showLoginbox($loginBox);
        hideLoginbox($loginBox);

        if (settings.pbbOpenID !== undefined && settings.pbbOpenID.sso_login === true) {
          if ($logOutButton.length) {
            $logOutButton.on('click', function (e) {
              console.log('Logout start');
              var API = $("#mobile-menu").data("mmenu");
              if (API) {
                API.close();
              }
              var $loader = '<img src="/sites/all/modules/custom/pbb_openid/css/images/loader.gif" />';
              $loginBox.find('.popup').html('<div id="openid-loader">' + $loader + '</div><link rel="stylesheet" type="text/css" href="/sites/all/modules/custom/pbb_openid/css/pbb_openid_iframe.css" media="screen" />');
              $loginBox.addClass('active');
              $loginBox.show();
            });
          }
        }
      }

      function showLoginbox(loginBox) {
        if (settings.pbbOpenID !== undefined) {
          if (settings.pbbOpenID.show === true) {
            console.log('Login internal theme start');
            console.log('Destination path - ' + window.location.pathname);

            let destination = 'homebox';
            if (window.location.pathname !== '/') {
              destination = window.location.pathname;
            }

            $.cookie('pbb_openid_destination', destination, {path: '/'});

            saveState();

            loginBox.find('iframe#sso-iframe').attr('src', settings.pbbOpenID.ref);
            loginBox.addClass('active');
            var API = $("#mobile-menu").data("mmenu");
            if (API) {
              API.close();
            }
          }
          else {
            $(document).on('click', '.meta-login a', function (e) {
              e.preventDefault();
              console.log('Login external theme start');
              console.log('Destination path - ' + window.location.pathname);

              let destination = 'homebox';
              if (window.location.pathname !== '/') {
                destination = window.location.pathname;
              }

              $.cookie('pbb_openid_destination', destination, {path: '/'});

              saveState();

              loginBox.find('iframe#sso-iframe').attr('src', settings.pbbOpenID.ref);
              loginBox.addClass('active');
              var API = $("#mobile-menu").data("mmenu");
              if (API) {
                API.close();
              }
              return false;
            });
          }
        }
      }

      function hideLoginbox(loginBox) {
        loginBox.click(function(e) {
          e.stopPropagation();
        });
        if ($('.meta-login').length) {
          loginBox.find('.overlay').click(function () {
            console.log('Login cancel');
            loginBox.removeClass('active');
            loginBox.find('iframe#sso-iframe').attr('src', '');
          });
        }
      }

      function saveState() {
        var state = getUrlParam('state');
        var url = '/openid-save-login-state/ajax';

        $.ajax({
          url: url,
          dataType: 'json',
          data: {user_state_token: state},
          type: 'POST',
        });
      }

      function getUrlParam(name) {
        var sURLVariables = settings.pbbOpenID.ref.split('&');
        for (var i = 0; i < sURLVariables.length; i++) {
          var sParameterName = sURLVariables[i].split('=');
          if (sParameterName[0] === name) {
            return sParameterName[1];
          }
        }
      }
    }
  }
})(jQuery, Drupal);