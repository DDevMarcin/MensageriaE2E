# Diagrama de Sequência — Task 00 (Build Maven, JUnit 5 e Empacotamento)

> Explicação da task: [../task00.txt](../task00.txt)

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Aluno / Script (scripts/*.bat ou *.sh)
    participant Mvnw as Maven Wrapper (mvnw / mvnw.cmd)
    participant Comp as maven-compiler-plugin (Java 21 + -Xlint:all)
    participant Test as maven-surefire-plugin (JUnit 5)
    participant Shade as maven-shade-plugin
    participant App as target/securechat-all.jar

    Note over Dev,App: Fluxo de Testes Automatizados (scripts/test)
    Dev->>Mvnw: .\mvnw.cmd test
    Mvnw->>Comp: Compila src/main/java e src/test/java
    Comp-->>Mvnw: OK (target/classes e target/test-classes, 0 warnings)
    Mvnw->>Test: Executa todos os @Test (ConstantsTest + 10 classes TP3)
    Test-->>Dev: 43/43 testes verdes (regressão TP3 garantida)

    Note over Dev,App: Fluxo de Empacotamento e Execução (scripts/demo-* ou run-*)
    Dev->>Mvnw: .\mvnw.cmd -DskipTests package
    Mvnw->>Comp: Garante classes compiladas
    Mvnw->>Shade: Empacota projeto + bibliotecas em JAR único
    Shade-->>App: Gera target/securechat-all.jar
    Dev->>App: java -cp target/securechat-all.jar securechat.tools.DemoScenarioRunner all
    App-->>Dev: Executa demos E2E, bitflip, replay e badframe
```
