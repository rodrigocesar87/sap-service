package br.andrew.sap.infrastructure.security.keycloak

import br.andrew.sap.services.cadastro.BussinessPlaceService
import br.andrew.sap.services.cadastro.EmployeesInfoService
import br.andrew.sap.services.security.Rule
import br.andrew.sap.services.security.interfaces.RuleService
import io.jsonwebtoken.Jwts
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.verifyNoInteractions
import br.andrew.sap.model.authentication.UserOriginEnum

/**
 * Perfis integracao_* (que existam na fonte de regras) so valem no token de service account de qualquer client;
 * usuario humano os perde; os demais perfis nao mudam.
 */
class KeycloakUserMapperIntegracaoTest {

    private val rules = object : RuleService {
        override fun get(role: String) =
            if (role in setOf("producao", "vendedor", "integracao_contas_pagar", "integracao_mutuo")) listOf(Rule("/**", "*")) else listOf()
    }
    private val properties = KeycloakProperties().apply { clientId = "sapvema" }
    private val employees = mock<EmployeesInfoService> { on { getSalesPersonCodeByEmployeeId(any()) } doReturn null }
    private val places = mock<BussinessPlaceService> { on { getFilialByEmployee(any()) } doReturn listOf() }
    private val mapper = KeycloakUserMapper(properties, employees, rules, places)

    private fun claims(extra: Map<String, Any>, vararg roles: String, realm: List<String> = listOf(), sapCode: Boolean = true) = Jwts.claims()
        .subject("u1")
        .add(if (sapCode) mapOf("sap_code" to "606") else mapOf())
        .add("resource_access", mapOf("sapvema" to mapOf("roles" to roles.toList())))
        .add("realm_access", mapOf("roles" to realm))
        .add(extra)
        .build()

    private fun sa(client: String) = mapOf("azp" to client, "preferred_username" to "service-account-$client", "client_id" to client)

    @Test
    fun `service account de qualquer client recebe seus perfis de integracao`() {
        val u = mapper.toUser(claims(sa("intercompany-integracao"), "integracao_mutuo", "vendedor", "default-roles-rovema"))
        assertEquals(listOf("integracao_mutuo"), u.roles)
        assertEquals("intercompany-integracao", u.id)
        assertEquals(UserOriginEnum.Integracao, u.origin)
        assertTrue(u.bussinesPlace.isEmpty())
        verifyNoInteractions(employees, places)
    }

    @Test
    fun `nota agil continua com integracao_contas_pagar`() {
        assertEquals(listOf("integracao_contas_pagar"),
            mapper.toUser(claims(sa("nota-agil-integracao"), "integracao_contas_pagar")).roles)
        assertEquals(listOf("integracao_contas_pagar"),
            mapper.toUser(claims(sa("nota-agil-integracao"), realm = listOf("integracao_contas_pagar"))).roles)
        // Keycloak antigo (clientId) e username sem diferenciar maiusculas.
        assertEquals(listOf("integracao_contas_pagar"), mapper.toUser(claims(mapOf("azp" to "nota-agil-integracao",
            "preferred_username" to "Service-Account-Nota-Agil-Integracao", "clientId" to "nota-agil-integracao"),
            "integracao_contas_pagar")).roles)
    }

    @Test
    fun `service account sem perfil de integracao e recusada`() {
        assertThrows<KeycloakUserProvisioningException> { mapper.toUser(claims(sa("intercompany-integracao"), "vendedor")) }
    }

    @Test
    fun `perfil de integracao fora da fonte de regras nao conta`() {
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(sa("intercompany-integracao"), "integracao_inexistente"))
        }
    }

    @Test
    fun `client_id diferente do azp nao e service account`() {
        // Cai no fluxo humano: sem sap_code, exige provisionamento e e recusado.
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(sa("intercompany-integracao") + ("client_id" to "outro-client"), "integracao_mutuo", sapCode = false))
        }
        // sem client_id nem clientId: nao prova que e o token do client.
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(mapOf("azp" to "intercompany-integracao", "preferred_username" to "service-account-intercompany-integracao"),
                "integracao_mutuo", sapCode = false))
        }
        // clientId (Keycloak antigo) diferente do azp, mesmo com client_id certo.
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(sa("intercompany-integracao") + ("clientId" to "outro-client"), "integracao_mutuo", sapCode = false))
        }
        // azp forjado sem ser a service account dele.
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(mapOf("azp" to "intercompany-integracao", "preferred_username" to "service-account-outro-client"),
                "integracao_mutuo", sapCode = false))
        }
    }

    @Test
    fun `usuario humano perde perfis de integracao`() {
        for (azp in listOf("sapvema", "nota-agil-integracao", "intercompany-integracao")) {
            val usuario = mapOf("azp" to azp, "preferred_username" to "fulano")
            assertThrows<KeycloakUserProvisioningException> {
                mapper.toUser(claims(usuario, "integracao_contas_pagar", realm = listOf("integracao_mutuo")))
            }
            assertEquals(listOf("vendedor"), mapper.toUser(claims(usuario, "vendedor", "integracao_mutuo")).roles)
            assertEquals(listOf("producao"), mapper.toUser(claims(usuario, "producao", "integracao_contas_pagar")).roles)
        }
    }

    @Test
    fun `demais perfis nao dependem de service account`() {
        assertEquals(listOf("producao"), mapper.toUser(claims(mapOf("azp" to "sapvema"), "producao")).roles)
    }

    @Test
    fun `role protegida e o perfil do rules yml`() {
        val rulesYml = javaClass.classLoader.getResource("rules.yml")!!.readText()
        assertEquals(true, rulesYml.lines().any { it == "  ${KeycloakUserMapper.ROLE_INTEGRACAO_CONTAS_PAGAR}:" })
    }

    @Test
    fun `service account sem sap_code e mapeada so com o perfil de integracao, sem consultar o SAP`() {
        val user = mapper.toUser(claims(sa("nota-agil-integracao"), "integracao_contas_pagar", "producao", "filial-2-matriz",
            sapCode = false))

        assertEquals(listOf("integracao_contas_pagar"), user.roles)
        assertEquals(UserOriginEnum.Integracao, user.origin)
        assertEquals("nota-agil-integracao", user.id)
        assertEquals("service-account-nota-agil-integracao", user.userName)
        assertEquals(listOf<Int>(), user.bussinesPlace)
        verifyNoInteractions(employees, places)
    }

    @Test
    fun `sem sap_code continua recusado para usuario e para service account sem o perfil`() {
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(mapOf("azp" to "sapvema", "preferred_username" to "fulano"), "producao", sapCode = false))
        }
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(mapOf("azp" to "nota-agil-integracao", "preferred_username" to "fulano"),
                "integracao_contas_pagar", sapCode = false))
        }
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(sa("nota-agil-integracao"), "producao", sapCode = false))
        }
        verify(employees, never()).getSalesPersonCodeByEmployeeId(any())
    }

    @Test
    fun `service account de client de integracao nunca usa o mapeamento normal`() {
        // Com sap_code, outra role do app e filial, mas sem o perfil de integracao: nenhum perfil (recusada).
        assertThrows<KeycloakUserProvisioningException> {
            mapper.toUser(claims(sa("nota-agil-integracao"), "producao", "filial-2-matriz", sapCode = true))
        }
        // Com o perfil: so ele, mesmo com sap_code, outra role e filial.
        val user = mapper.toUser(claims(sa("nota-agil-integracao"), "producao", "filial-2-matriz", "integracao_contas_pagar",
            sapCode = true))
        assertEquals(listOf("integracao_contas_pagar"), user.roles)
        assertEquals(listOf<Int>(), user.bussinesPlace)
        assertEquals(UserOriginEnum.Integracao, user.origin)
        verifyNoInteractions(employees, places)
    }
}
