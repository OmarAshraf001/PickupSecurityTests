package Security;

import io.restassured.http.ContentType;
import org.testng.annotations.Test;

import static io.restassured.RestAssured.*;
import static org.hamcrest.Matchers.*;

public class ForgetPasswordSecurityTests {

    String token = "bca27763f5f30353ba0ee3d2ebd8951994f5016e269bbd781798e2884274d631";
    String baseUrl = "https://stg-app.bosta.co/api/v2/users/forget-password";

    private String generatePayload(String email) {
        return String.format("""
                {
                  "email": "%s"
                }
                """, email);
    }

    @Test(priority = 1, groups = "ForgetPassword")
    public void testMissingAuthorization() {

        given()
            .contentType(ContentType.JSON)
            .body(generatePayload("amirad.mojasa+991@bostaa.co"))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(401), is(403)));
    }

    @Test(priority = 2, groups = "ForgetPassword")
    public void testInvalidToken() {

        given()
            .header("Authorization", "INVALID_TOKEN")
            .contentType(ContentType.JSON)
            .body(generatePayload("amira.mosa+991@bosta.co"))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(401), is(403)));
    }

    @Test(priority = 3, groups = "ForgetPassword")
    public void testInvalidEmailFormat() {

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(generatePayload("invalid-email-format"))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(400), is(422)));
    }

    @Test(priority = 4, groups = "ForgetPassword")
    public void testSQLInjectionEmail() {

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(generatePayload("' OR 1=1 --"))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(400), is(422)));
    }

    @Test(priority = 5, groups = "ForgetPassword")
    public void testEmptyEmail() {

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(generatePayload(""))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(400), is(422)));
    }

    @Test(priority = 6, groups = "ForgetPassword")
    public void testNonExistingEmail() {

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(generatePayload("notfounduser123@bosta.co"))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(200), is(404)));
    }

    @Test(priority = 7, groups = "ForgetPassword")
    public void testRateLimit() {

        for (int i = 0; i < 50; i++) {

            given()
                .header("Authorization", token)
                .contentType(ContentType.JSON)
                .body(generatePayload("amira.mosa+991@bosta.co"))
            .when()
                .post(baseUrl)
            .then().log().all()
                .statusCode(anyOf(is(200), is(429)));
        }
    }
}