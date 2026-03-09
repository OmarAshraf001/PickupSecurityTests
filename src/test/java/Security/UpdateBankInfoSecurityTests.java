package Security;

import io.restassured.http.ContentType;
import org.testng.annotations.Test;

import static io.restassured.RestAssured.*;
import static org.hamcrest.Matchers.*;

public class UpdateBankInfoSecurityTests {

    String token = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6InVydmIxOWNKT0E4M044eHY2d0lzUCIsInJvbGVzIjpbIkJVU0lORVNTX0FETUlOIl0sImJ1c2luZXNzQWRtaW5JbmZvIjp7ImJ1c2luZXNzSWQiOiI2U2xuRmpodjVPRWFESWFBZWVjdGciLCJidXNpbmVzc05hbWUiOiJ0ZXN0IGNvbXBhbnkgbmFtZSJ9LCJlbWFpbCI6ImFtaXJhLm1vc2ErOTkxQGJvc3RhLmNvIiwicGhvbmUiOiIrMjAxMDU1NTkyODI5IiwiY291bnRyeSI6eyJfaWQiOiI2MGU0NDgyYzdjYjdkNGJjNDg0OWM0ZDUiLCJuYW1lIjoiRWd5cHQiLCJuYW1lQXIiOiLZhdi12LEiLCJjb2RlIjoiRUcifSwidG9rZW5UeXBlIjoiQUNDRVNTIiwidG9rZW5WZXJzaW9uIjoiVjIiLCJzZXNzaW9uSWQiOiIwMUtLODBBR0dUWkNWTTZDWUNEQzNHRjBIMiIsImlhdCI6MTc3MzAxNjUzMSwiZXhwIjoxNzc0MjI2MTMxfQ.9yIphLOmrew13IEa6TvddiGec49nSrA3V9fuxzyxAAs";
 // hardcoded for now
    String baseUrl = "https://stg-app.bosta.co/api/v2/businesses/add-bank-info";

    private String generatePayload(String beneficiaryName, String accountNumber, String ibanNumber, String otp) {
        return String.format("""
                {
                  "bankInfo": {
                    "beneficiaryName": "%s",
                    "bankName": "NBG - البنك الأهلي اليوناني مصر",
                    "accountNumber": "%s",
                    "ibanNumber": "%s"
                  },
                  "paymentInfoOtp": "%s"
                }
                """, beneficiaryName, accountNumber, ibanNumber, otp);
    }

    @Test(priority = 1, groups = "BankInfo")
    public void testMissingAuthorization() {
        given()
            .contentType(ContentType.JSON)
            .body(generatePayload("test", "123456789123456", "EG123456789012345678901276543", "123456"))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(401);
    }

    @Test(priority = 2, groups = "BankInfo")
    public void testInvalidToken() {
        given()
            .header("Authorization", "INVALID_TOKEN")
            .contentType(ContentType.JSON)
            .body(generatePayload("test", "123456789123456", "EG123456789012345678901276543", "123456"))
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(401), is(403)));
    }

    @Test(priority = 3, groups = "BankInfo")
    public void testSQLInjection() {
        String payload = generatePayload("' OR 1=1 --", "123456789123456", "EG123456789012345678901276543", "123456");
        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(200), is(400), is(422)));
    }

    @Test(priority = 4, groups = "BankInfo")
    public void testInvalidIBAN() {
        String payload = generatePayload("test name", "123456789123456", "INVALID_IBAN", "123456");
        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(400), is(422)));
    }

    @Test(priority = 5, groups = "BankInfo")
    public void testEmptyAccountNumber() {
        String payload = generatePayload("test name", "", "EG123456789012345678901276543", "123456");
        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(400), is(422)));
    }

    @Test(priority = 6, groups = "BankInfo")
    public void testRateLimit() {
        for (int i = 0; i < 50; i++) {
            given()
                .header("Authorization", token)
                .contentType(ContentType.JSON)
                .body(generatePayload("test name", "123456789123456", "EG123456789012345678901276543", "123456"))
            .when()
                .post(baseUrl)
            .then().log().all()
                .statusCode(anyOf(is(200), is(429)));
        }
    }

    @Test(priority = 7, groups = "BankInfo")
    public void testWrongOTP() {
        String payload = generatePayload("test name", "123456789123456", "EG123456789012345678901276543", "0000"); // deliberately wrong OTP

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post(baseUrl)
        .then().log().all()
            .statusCode(anyOf(is(400), is(422)))
            .body("message", containsString("OTP you sent is wrong or expired"));
    }
}