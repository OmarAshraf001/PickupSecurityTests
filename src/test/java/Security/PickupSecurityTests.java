package Security;

import io.restassured.http.ContentType;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.time.LocalDate;
import java.util.Random;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

public class PickupSecurityTests extends BaseTest {

    String token = "bca27763f5f30353ba0ee3d2ebd8951994f5016e269bbd781798e2884274d631";

    // Helper method to generate random future date
    private String getRandomDate() {
        LocalDate date = LocalDate.now().plusDays(new Random().nextInt(30) + 1);
        return date.toString();
    }

    // Helper method to generate random contact person
    private String generateRandomContact() {
        String name = "TestUser" + new Random().nextInt(1000);
        String email = "test" + new Random().nextInt(1000) + "@example.com";
        String phone = "+2010" + (1000000 + new Random().nextInt(9000000));
        return String.format("""
            {
              "_id":"_sCFBrHGi",
              "name":"%s",
              "email":"%s",
              "phone":"%s"
            }
            """, name, email, phone);
    }

    // DataProvider for parcel fuzzing
    @DataProvider(name = "parcelValues")
    public Object[][] parcelValues() {
        return new Object[][] {
            {0},
            {-1},
            {1},
            {10},
            {999999},
        };
    }

    // Missing authorization
    @Test(priority = 1, groups = "Pickup")
    public void testMissingAuthorization() {
        String payload = String.format("""
            {
              "businessLocationId":"MFqXsoFhxO",
              "contactPerson":%s,
              "scheduledDate":"%s",
              "numberOfParcels":3,
              "hasBigItems":false,
              "repeatedData":{"repeatedType":"One Time"},
              "creationSrc":"Web"
            }
            """, generateRandomContact(), getRandomDate());

        given()
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post("/pickups")
        .then().log().all()
            .statusCode(404);
    }

    // Invalid token
    @Test(priority = 2, groups = "Pickup")
    public void testInvalidToken() {
        String payload = String.format("""
            {
              "businessLocationId":"MFqXsoFhxO",
              "contactPerson":%s,
              "scheduledDate":"%s",
              "numberOfParcels":3,
              "hasBigItems":false,
              "repeatedData":{"repeatedType":"One Time"},
              "creationSrc":"Web"
            }
            """, generateRandomContact(), getRandomDate());

        given()
            .header("Authorization", "INVALID_TOKEN")
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post("/pickups")
        .then().log().all()
            .statusCode(anyOf(is(401), is(403),is(400)));
    }

    // SQL injection
    @Test(priority = 3, groups = "Pickup")
    public void testSQLInjection() {
        String payload = String.format("""
            {
              "businessLocationId":"MFqXsoFhxO",
              "contactPerson":{
                "_id":"_sCFBrHGi",
                "name":"' OR 1=1 --",
                "email":"sql@test.com",
                "phone":"+201055592829"
              },
              "scheduledDate":"%s",
              "numberOfParcels":1,
              "hasBigItems":false,
              "repeatedData":{"repeatedType":"One Time"},
              "creationSrc":"Web"
            }
            """, getRandomDate());

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post("/pickups")
        .then().log().all()
            .statusCode(anyOf(is(400), is(200), is(422)));
    }

    // XSS injection
    @Test(priority = 4, groups = "Pickup")
    public void testXSSInjection() {
        String payload = String.format("""
            {
              "businessLocationId":"MFqXsoFhxO",
              "contactPerson":{
                "_id":"_sCFBrHGi",
                "name":"<script>alert(1)</script>",
                "email":"xss@test.com",
                "phone":"+201055592829"
              },
              "scheduledDate":"%s",
              "numberOfParcels":1,
              "hasBigItems":false,
              "repeatedData":{"repeatedType":"One Time"},
              "creationSrc":"Web"
            }
            """, getRandomDate());

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post("/pickups")
        .then().log().all()
            .statusCode(anyOf(is(400), is(200), is(422)));
    }

    // Parcel fuzzing (zero, negative, large)
    @Test(priority = 5, dataProvider = "parcelValues", groups = "Pickup")
    public void testParcelValidation(int parcels) {
        String payload = String.format("""
            {
              "businessLocationId":"MFqXsoFhxO",
              "contactPerson":%s,
              "scheduledDate":"%s",
              "numberOfParcels":%d,
              "hasBigItems":false,
              "repeatedData":{"repeatedType":"One Time"},
              "creationSrc":"Web"
            }
            """, generateRandomContact(), getRandomDate(), parcels);

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post("/pickups")
        .then().log().all()
            .statusCode(anyOf(is(400), is(422), is(200))); // some APIs accept zero parcels
    }

    // Missing required fields
    @Test(priority = 6, groups = "Pickup")
    public void testMissingRequiredFields() {
        String payload = String.format("""
            {
              "contactPerson":%s,
              "numberOfParcels":3
            }
            """, generateRandomContact());

        given()
            .header("Authorization", token)
            .contentType(ContentType.JSON)
            .body(payload)
        .when()
            .post("/pickups")
        .then().log().all()
            .statusCode(400);
    }

    // Rate limiting
    @Test(priority = 7, groups = "Pickup")
    public void testRateLimit() {
        for (int i = 0; i < 100; i++) {
            String payload = String.format("""
                {
                  "businessLocationId":"MFqXsoFhxO",
                  "contactPerson":%s,
                  "scheduledDate":"%s",
                  "numberOfParcels":1,
                  "hasBigItems":false,
                  "repeatedData":{"repeatedType":"One Time"},
                  "creationSrc":"Web"
                }
                """, generateRandomContact(), getRandomDate());

            given()
                .header("Authorization", token)
                .contentType(ContentType.JSON)
                .body(payload)
            .when()
                .post("/pickups")
            .then().log().all()
                .statusCode(anyOf(is(200), is(429), is(400)));
        }
    }
}