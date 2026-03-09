# Bosta API Security Automation Tests

## Project Overview

This project contains **automated API security and validation tests** developed for the Bosta technical assessment.

The goal of this project is to validate the **security, input validation, and reliability of several APIs** using automated testing.

The automation framework is implemented using:

* **Java**
* **RestAssured**
* **TestNG**
* **Maven**
* **Jenkins (CI/CD)**

The tests focus on verifying API behavior under both **normal and malicious scenarios**, such as invalid tokens, missing authentication, SQL injection attempts, and invalid input values.

---

# APIs Tested

## 1. Create Pickup

This API is used to create a pickup request.

Security tests validate:

* Authentication handling
* Invalid inputs
* Malicious payload attempts
* API error handling

---

## 2. Update Bank Information

This API allows businesses to update their **bank account details** so collected order payments can be transferred.

Security tests validate:

* Authorization requirements
* OTP validation
* IBAN and account number validation
* Malicious input protection

---

## 3. Forget Password

This API allows users to request a **password reset link** by submitting their email address.

Security tests validate:

* Email input validation
* Authorization checks
* Protection against malicious input
* Rate limiting behavior

---

# Security Test Scenarios

The following **security and validation scenarios** were implemented across the APIs.

## Authentication Tests

* Missing Authorization token
* Invalid Authorization token
* Expired or malformed token validation

## Input Validation

* Empty fields
* Invalid email formats
* Invalid IBAN values
* Invalid account numbers

## Injection Testing

Tests were executed to validate API protection against injection attacks such as:

* SQL Injection

Example payload:

```
' OR 1=1 --
```

## OTP Validation

* Invalid OTP
* Expired OTP handling

## Rate Limiting

Multiple rapid requests were sent to validate API protection against **brute-force or spam requests**.

## Error Handling Validation

The tests verify correct API responses and HTTP status codes such as:

* 200 OK
* 400 Bad Request
* 401 Unauthorized
* 403 Forbidden
* 422 Validation Error
* 429 Too Many Requests

---

# Project Structure

```
project-root
│
├── src
│   └── test
│       └── java
│           └── Security
│               ├── PickupSecurityTests.java
│               ├── UpdateBankInfoSecurityTests.java
│               └── ForgetPasswordSecurityTests.java
│
├── pom.xml
└── README.md
```

---

# Technologies Used

## Programming Language

Java

## Test Framework

TestNG

## API Testing Library

RestAssured

## Build Tool

Maven

## Continuous Integration

Jenkins

## Version Control

Git / GitHub

---

# Dependencies

Main dependencies used in the project:

* RestAssured
* TestNG
* Maven Surefire Plugin

All dependencies are managed through the **Maven `pom.xml` file**.

---

# How to Run the Tests Locally

## Step 1: Clone the Repository

```
git clone <repository-url>
```

## Step 2: Navigate to the Project Folder

```
cd project-name
```

## Step 3: Run the Tests

```
mvn clean test
```

This will execute all automated tests.

---

# Test Reports

After execution, Maven generates test reports in:

```
target/surefire-reports
```

These reports include:

* Test execution results
* Passed and failed test cases
* Detailed logs

---

# CI/CD Integration

The project is integrated with **Jenkins** to automate test execution.

## Jenkins Setup

A **Maven Jenkins job** was configured to run the automation suite using:

```
clean test
```

## CI/CD Workflow

1. Code is pushed to the repository
2. Jenkins pulls the latest code
3. Maven executes the test suite
4. Test results are generated and displayed in Jenkins

This setup enables **continuous validation of API behavior and security**.

---

# Test Execution Flow

```
TestNG Tests
     │
     ▼
 RestAssured
     │
     ▼
   Bosta APIs
     │
     ▼
 Response Validation
     │
     ▼
  TestNG Assertions
     │
     ▼
     Maven
     │
     ▼
   Jenkins CI
```

---

# Key Focus Areas

The automation suite focuses on:

* API authentication security
* Input validation
* Error handling
* Protection against malicious inputs
* Stability under multiple requests

---

# Notes

For testing purposes, authentication tokens were included directly within the test classes.

In a production automation framework, tokens would typically be **generated dynamically through authentication APIs** and managed using environment variables or secure configuration.

---

# Author

Automation Test Engineer Candidate
Bosta Technical Assessment
