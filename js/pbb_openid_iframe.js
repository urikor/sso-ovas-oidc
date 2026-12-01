(function ($, Drupal) {
  Drupal.behaviors.pbbOpenIdIFrame = {
    attach: function (context, settings) {
      var $loader = '<img src="/sites/all/modules/custom/pbb_openid/css/images/loader.gif" />';
      var isIFrame = inIframe();
      if (isIFrame) {
        if (settings.pbbOpenIdIFrame !== undefined) {
          if (settings.pbbOpenIdIFrame.reload === true) {
            if (settings.pbbOpenIdIFrame.mode !== undefined && settings.pbbOpenIdIFrame.mode === 'login_error') {
              console.log('Login error redirect');
              window.parent.location = settings.pbbOpenIdIFrame.ref;
            }
            $('body').html('<div id="openid-loader">' + $loader + '</div>');

            var ref = 'homebox';
            if (settings.pbbOpenIdIFrame.dashboard !== undefined) {
              console.log('Login redirect');
              ref = settings.pbbOpenIdIFrame.dashboard;
            }
            else {
              console.log('Login go to "homebox" page');
            }

            var pbbOpenIdIFrame = window.parent;
            if (pbbOpenIdIFrame.evWrapper !== undefined) {
              var paramObj = {
                'mode' : 'login',
                'ref' : ref,
              };
              pbbOpenIdIFrame.evWrapper('sso-login', paramObj);
            }
          }
        }
      }

      function inIframe() {
        try {
          return window.self !== window.parent;
        }
        catch (e) {
          return true;
        }
      }
    }
  };

})(jQuery, Drupal);
