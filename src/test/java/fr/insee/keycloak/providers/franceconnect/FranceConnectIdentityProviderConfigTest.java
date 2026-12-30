package fr.insee.keycloak.providers.franceconnect;

import static fr.insee.keycloak.providers.franceconnect.FCFixture.givenConfigForIntegrationPlusAndEidasLevel2;
import static fr.insee.keycloak.providers.franceconnect.FCFixture.givenConfigWithSelectedEnvAndSelectedEidasLevel;
import static fr.insee.keycloak.providers.franceconnect.FranceConnectIdentityProviderFactory.getFcProviderMappers;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import fr.insee.keycloak.providers.common.EidasLevel;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator.ReplaceUnderscores;
import org.junit.jupiter.api.Test;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.RealmModel;
import org.mockito.ArgumentCaptor;

@DisplayNameGeneration(ReplaceUnderscores.class)
class FranceConnectIdentityProviderConfigTest {

  @Test
  void should_initialize_config_with_selected_eidas_level_from_admin_interface() {
    var config = givenConfigWithSelectedEnvAndSelectedEidasLevel("integration_v1", "eidas1");

    assertThat(config.getEidasLevel()).isEqualTo(EidasLevel.EIDAS1);

    config = givenConfigWithSelectedEnvAndSelectedEidasLevel("integration_v1", "eidas2");

    assertThat(config.getEidasLevel()).isEqualTo(EidasLevel.EIDAS2);

    config = givenConfigWithSelectedEnvAndSelectedEidasLevel("integration_v1", "eidas3");

    assertThat(config.getEidasLevel()).isEqualTo(EidasLevel.EIDAS3);
  }

  @Test
  void
      should_initialize_config_with_url_properties_corresponding_to_selected_environment_from_admin_interface() {
    var config = givenConfigForIntegrationPlusAndEidasLevel2();

    assertThat(config.getAuthorizationUrl()).isNotNull().endsWith("/authorize");
    assertThat(config.getTokenUrl()).isNotNull().endsWith("/token");
    assertThat(config.getUserInfoUrl()).isNotNull().endsWith("/userinfo");
    assertThat(config.getLogoutUrl()).isNotNull().endsWith("/session/end");
    assertThat(config.getIssuer()).isNotNull();
    assertThat(config.isUseJwksUrl()).isTrue();
    assertThat(config.getJwksUrl()).endsWith("/jwks");
  }

  @Test
  void
      should_initialize_config_with_selected_ignoreAbsentStateParameterLogout_from_admin_interface() {
    var config = givenConfigForIntegrationPlusAndEidasLevel2();

    assertThat(config.isIgnoreAbsentStateParameterLogout()).isFalse();
  }

  @Test
  void should_initialize_config_with_signature_validation() {
    var config = givenConfigForIntegrationPlusAndEidasLevel2();

    assertThat(config.isValidateSignature()).isTrue();
  }

  @Test
  void should_initialize_config_without_backchannel_support() {
    var config = givenConfigForIntegrationPlusAndEidasLevel2();

    assertThat(config.isBackchannelSupported()).isFalse();
  }

  @Test
  void should_create_identity_mappers_when_saving_configuration_for_the_first_time() {
    var unsavedConfig = givenConfigForIntegrationPlusAndEidasLevel2();
    var realm = mock(RealmModel.class);

    unsavedConfig.validate(realm);

    verify(realm, times(getFcProviderMappers().size())).addIdentityProviderMapper(any());

    var alreadySavedConfig = givenConfigForIntegrationPlusAndEidasLevel2();
    var unusedRealm = mock(RealmModel.class);
    alreadySavedConfig.getConfig().put("isCreated", "true");

    alreadySavedConfig.validate(unusedRealm);

    verify(unusedRealm, never()).addIdentityProviderMapper(any());
  }

  @Test
  void should_attach_default_mappers_to_the_alias_chosen_by_the_user() {
    var config = givenConfigForIntegrationPlusAndEidasLevel2();
    config.setAlias("my-franceconnect");
    var realm = mock(RealmModel.class);

    config.validate(realm);

    var mappers = ArgumentCaptor.forClass(IdentityProviderMapperModel.class);
    verify(realm, atLeastOnce()).addIdentityProviderMapper(mappers.capture());
    assertThat(mappers.getAllValues())
        .extracting(IdentityProviderMapperModel::getIdentityProviderAlias)
        .containsOnly("my-franceconnect");
  }
}
