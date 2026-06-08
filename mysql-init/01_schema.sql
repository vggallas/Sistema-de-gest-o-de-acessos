CREATE DATABASE IF NOT EXISTS access_matrix CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE access_matrix;

CREATE TABLE IF NOT EXISTS profiles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS modules (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    slug VARCHAR(50) NOT NULL UNIQUE,
    description TEXT,
    icon VARCHAR(50) DEFAULT 'box',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS permissions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    profile_id INT NOT NULL,
    module_id INT NOT NULL,
    can_read BOOLEAN DEFAULT FALSE,
    can_create BOOLEAN DEFAULT FALSE,
    can_update BOOLEAN DEFAULT FALSE,
    can_delete BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    FOREIGN KEY (module_id) REFERENCES modules(id) ON DELETE CASCADE,
    UNIQUE KEY unique_profile_module (profile_id, module_id)
);

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    profile_id INT NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    avatar_initials VARCHAR(3),
    last_login TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (profile_id) REFERENCES profiles(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    user_name VARCHAR(100),
    action VARCHAR(50) NOT NULL,
    module VARCHAR(100),
    resource_id INT,
    description TEXT,
    ip_address VARCHAR(45),
    status ENUM('success', 'denied', 'error') DEFAULT 'success',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

INSERT INTO profiles (name, description) VALUES
('Administrador', 'Acesso total ao sistema, pode gerenciar usuários, perfis e permissões'),
('Usuário', 'Acesso operacional básico aos módulos do ERP'),
('Analista', 'Acesso de leitura e auditoria em todos os módulos');

INSERT INTO modules (name, slug, description, icon) VALUES
('Gestão de Usuários', 'users', 'Cadastro e gerenciamento de usuários do sistema', 'users'),
('Gestão de Perfis', 'profiles', 'Criação e configuração de perfis de acesso', 'shield'),
('Matriz de Permissões', 'permissions', 'Definição e visualização da matriz de permissões', 'grid'),
('Financeiro', 'financial', 'Módulo financeiro do ERP (contas, pagamentos)', 'dollar-sign'),
('Estoque', 'inventory', 'Controle de estoque e inventário', 'package'),
('Vendas', 'sales', 'Gestão de vendas e pedidos', 'shopping-cart'),
('Relatórios', 'reports', 'Geração de relatórios e dashboards', 'bar-chart-2'),
('Auditoria', 'audit', 'Logs de auditoria e rastreabilidade de ações', 'search');

INSERT INTO permissions (profile_id, module_id, can_read, can_create, can_update, can_delete)
SELECT 1, id, TRUE, TRUE, TRUE, TRUE FROM modules;

INSERT INTO permissions (profile_id, module_id, can_read, can_create, can_update, can_delete) VALUES
(2, 1, FALSE, FALSE, FALSE, FALSE),  
(2, 2, FALSE, FALSE, FALSE, FALSE),  
(2, 3, FALSE, FALSE, FALSE, FALSE),  
(2, 4, TRUE,  TRUE,  TRUE,  FALSE),  
(2, 5, TRUE,  TRUE,  TRUE,  FALSE),  
(2, 6, TRUE,  TRUE,  TRUE,  FALSE),  
(2, 7, TRUE,  FALSE, FALSE, FALSE),  
(2, 8, FALSE, FALSE, FALSE, FALSE);  

INSERT INTO permissions (profile_id, module_id, can_read, can_create, can_update, can_delete) VALUES
(3, 1, TRUE,  FALSE, FALSE, FALSE),
(3, 2, TRUE,  FALSE, FALSE, FALSE),
(3, 3, TRUE,  FALSE, FALSE, FALSE),
(3, 4, TRUE,  FALSE, FALSE, FALSE),
(3, 5, TRUE,  FALSE, FALSE, FALSE),
(3, 6, TRUE,  FALSE, FALSE, FALSE),
(3, 7, TRUE,  FALSE, FALSE, FALSE),
(3, 8, TRUE,  FALSE, FALSE, FALSE);

INSERT INTO users (name, email, password_hash, profile_id, avatar_initials) VALUES
('Admin Sistema', 'admin@sistema.com', 'pbkdf2:sha256:600000$placeholder_admin', 1, 'AS'),
('João Silva', 'joao@sistema.com', 'pbkdf2:sha256:600000$placeholder_user', 2, 'JS'),
('Ana Souza', 'ana@sistema.com', 'pbkdf2:sha256:600000$placeholder_analyst', 3, 'AS');
