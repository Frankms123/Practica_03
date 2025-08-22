const express = require('express');
const router = express.Router();
const mongoose = require('mongoose');
const { authenticateToken, requireRoot } = require('../middleware/auth');

const User = mongoose.model('Users');

// GET: Obtener todos los usuarios - Solo ROOT
router.get('/', authenticateToken, requireRoot, async (req, res) => {
    try {
        const users = await User.find({}).select('-password');
        
        const usersWithRoleInfo = users.map(user => ({
            id: user._id,
            name: user.name,
            email: user.email,
            role: user.role,
            roleInfo: user.getRoleInfo(),
            isActive: user.isActive,
            lastLogin: user.lastLogin,
            loginAttempts: user.loginAttempts,
            lockedUntil: user.lockedUntil,
            createdAt: user.createdAt,
            updatedAt: user.updatedAt
        }));

        res.status(200).json({
            status_code: 200,
            status_message: 'Ok',
            count: users.length,
            data: users.length === 0 ? { message: 'Usuarios no encontrados' } : usersWithRoleInfo
        });

    } catch (error) {
        res.status(500).json({
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: 'Error retrieving users', error: error.message }
        });
    }
});

// GET: Obtener un usuario por ID - Solo ROOT
router.get('/:userId', authenticateToken, requireRoot, async (req, res) => {
    try {
        const user = await User.findById(req.params.userId).select('-password');
        
        if (!user) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'User not found' }
            });
        }

        const userWithRoleInfo = {
            id: user._id,
            name: user.name,
            email: user.email,
            role: user.role,
            roleInfo: user.getRoleInfo(),
            isActive: user.isActive,
            lastLogin: user.lastLogin,
            loginAttempts: user.loginAttempts,
            lockedUntil: user.lockedUntil,
            createdAt: user.createdAt,
            updatedAt: user.updatedAt
        };

        res.status(200).json({
            status_code: 200,
            status_message: 'Ok',
            data: userWithRoleInfo
        });

    } catch (error) {
        res.status(500).json({
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: 'Error retrieving user', error: error.message }
        });
    }
});

// PUT: Actualizar usuario por ID - Solo ROOT
router.put('/:userId', authenticateToken, requireRoot, async (req, res) => {
    try {
        const { name, email, role, isActive } = req.body;
        const userId = req.params.userId;

        const userToUpdate = await User.findById(userId);
        if (!userToUpdate) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'User not found' }
            });
        }

        // Proteger usuario ROOT de modificaciones (excepto contraseña)
        if (userToUpdate.role === 'ROOT') {
            return res.status(403).json({
                status_code: 403,
                status_message: 'Forbidden',
                data: { message: 'ROOT user cannot be modified. solo Podremos modificar la contraseña.' }
            });
        }

        // Preparar datos de actualización
        const updateData = {};
        if (name !== undefined) updateData.name = name.trim();
        if (email !== undefined) {
            // Verificar si el nuevo email ya existe en otro usuario
            const existingUser = await User.findOne({ 
                email: email.toLowerCase(), 
                _id: { $ne: userId } 
            });
            if (existingUser) {
                return res.status(409).json({
                    status_code: 409,
                    status_message: 'Conflict',
                    data: { message: 'Email ya existe para algun otro usuario usuario' }
                });
            }
            updateData.email = email.toLowerCase();
        }
        if (role !== undefined) {
            const validRoles = ['USER', 'MODERATOR', 'ADMIN'];
            if (!validRoles.includes(role)) {
                return res.status(400).json({
                    status_code: 400,
                    status_message: 'Bad Request',
                    data: { message: 'Role invalido. roles validos: USER, MODERATOR, ADMIN' }
                });
            }
            updateData.role = role;
        }
        if (isActive !== undefined) updateData.isActive = isActive;

        // Actualizar usuario
        const updatedUser = await User.findByIdAndUpdate(
            userId,
            updateData,
            { new: true, runValidators: true }
        ).select('-password');

        const userResponse = {
            id: updatedUser._id,
            name: updatedUser.name,
            email: updatedUser.email,
            role: updatedUser.role,
            roleInfo: updatedUser.getRoleInfo(),
            isActive: updatedUser.isActive,
            updatedAt: updatedUser.updatedAt
        };

        res.status(200).json({
            status_code: 200,
            status_message: 'Updated',
            data: {
                message: 'User updated successfully',
                user: userResponse
            }
        });

    } catch (error) {
        res.status(500).json({
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: 'Error updating user', error: error.message }
        });
    }
});

// DELETE: Eliminar usuario por ID - Solo ROOT
router.delete('/:userId', authenticateToken, requireRoot, async (req, res) => {
    try {
        const userId = req.params.userId;

        // Buscar el usuario a eliminar
        const userToDelete = await User.findById(userId);
        if (!userToDelete) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'User not found' }
            });
        }

        // Proteger usuario ROOT de eliminación
        if (userToDelete.role === 'ROOT') {
            return res.status(403).json({
                status_code: 403,
                status_message: 'Forbidden',
                data: { message: 'ROOT user cannot be deleted' }
            });
        }

        // Prevenir auto-eliminación
        if (userId === req.user.id.toString()) {
            return res.status(403).json({
                status_code: 403,
                status_message: 'Forbidden',
                data: { message: 'You cannot delete your own account' }
            });
        }

        // Eliminar usuario
        await User.findByIdAndDelete(userId);

        res.status(200).json({
            status_code: 200,
            status_message: 'Deleted',
            data: { message: `User ${userToDelete.name} (${userToDelete.email}) deleted successfully` }
        });

    } catch (error) {
        res.status(500).json({
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: 'Error deleting user', error: error.message }
        });
    }
});

// PUT: Activar/Desactivar usuario - Solo ROOT
router.put('/:userId/toggle-status', authenticateToken, requireRoot, async (req, res) => {
    try {
        const userId = req.params.userId;

        // Buscar el usuario
        const user = await User.findById(userId);
        if (!user) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'User not found' }
            });
        }

        // Proteger usuario ROOT
        if (user.role === 'ROOT') {
            return res.status(403).json({
                status_code: 403,
                status_message: 'Forbidden',
                data: { message: 'ROOT user status cannot be changed' }
            });
        }

        // Prevenir auto-desactivación
        if (userId === req.user.id.toString()) {
            return res.status(403).json({
                status_code: 403,
                status_message: 'Forbidden',
                data: { message: 'You cannot deactivate your own account' }
            });
        }

        // Cambiar estado
        user.isActive = !user.isActive;
        await user.save();

        res.status(200).json({
            status_code: 200,
            status_message: 'Updated',
            data: { 
                message: `User ${user.isActive ? 'activated' : 'deactivated'} successfully`,
                user: {
                    id: user._id,
                    name: user.name,
                    email: user.email,
                    isActive: user.isActive
                }
            }
        });

    } catch (error) {
        res.status(500).json({
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: 'Error changing user status', error: error.message }
        });
    }
});

// PUT: Resetear intentos de login fallidos - Solo ROOT
router.put('/:userId/reset-login-attempts', authenticateToken, requireRoot, async (req, res) => {
    try {
        const userId = req.params.userId;

        const user = await User.findById(userId);
        if (!user) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'User not found' }
            });
        }

        await user.resetLoginAttempts();

        res.status(200).json({
            status_code: 200,
            status_message: 'Updated',
            data: { 
                message: 'Login attempts reset successfully',
                user: {
                    id: user._id,
                    name: user.name,
                    email: user.email
                }
            }
        });

    } catch (error) {
        res.status(500).json({
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: 'Error resetting login attempts', error: error.message }
        });
    }
});

module.exports = router;